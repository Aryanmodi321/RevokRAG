"""S0 alignment: the security layer over swappable permission backends.

The same contracts (shared FaultState, outage only via AuthorizationUnavailable,
independent oracle reader, copied-ACL sync) and the exact 21-experiment battery
must hold whether permissions live in memory, in SQLite, or in PostgreSQL.
PostgreSQL tests run when REVOKRAG_PG_DSN (admin role) is set; the oracle uses
REVOKRAG_PG_ORACLE_DSN (a separate, SELECT-only role) when given.
"""
import os
import sqlite3
import uuid

import pytest

from revokrag_security import BatteryRunner, SecurityConfig, SecurityEnvironment
from revokrag_security.embeddings import HashingEmbedder
from revokrag_security.fixtures import ALICE, BOB, FALCON_ID
from revokrag_security.permissions import (AuthorizationUnavailable, GroundTruthUnavailable, PermissionBackend,
                                           in_memory_backend)
from revokrag_security.permissions_sql import (SqlGroundTruthReader, SqlPermissionAdmin,
                                               SqlPermissionService)
from revokrag_security.types import FaultState

PG_DSN = os.environ.get("REVOKRAG_PG_DSN")
PG_ORACLE_DSN = os.environ.get("REVOKRAG_PG_ORACLE_DSN") or PG_DSN


def sqlite_factory(tmp_path):
    path = str(tmp_path / "perm.sqlite3")

    def make(faults, vs, table="revokrag_acl"):
        c = lambda: sqlite3.connect(path)          # noqa: E731
        return PermissionBackend(SqlPermissionAdmin(c, faults, vs, table=table),
                                 SqlPermissionService(c, faults, table=table),
                                 SqlGroundTruthReader(c, table=table))
    return make


def pg_factory(_tmp_path):
    psycopg = pytest.importorskip("psycopg")
    table = f"revokrag_acl_{uuid.uuid4().hex[:8]}"

    def make(faults, vs, table=table):
        admin_c = lambda: psycopg.connect(PG_DSN)            # noqa: E731
        oracle_c = lambda: psycopg.connect(PG_ORACLE_DSN)    # noqa: E731
        admin = SqlPermissionAdmin(admin_c, faults, vs, table=table, paramstyle="format")
        if PG_ORACLE_DSN != PG_DSN:
            with admin_c() as conn:
                conn.execute(f"GRANT SELECT ON {table} TO revokrag_oracle")
        return PermissionBackend(admin, SqlPermissionService(admin_c, faults, table=table, paramstyle="format"),
                                 SqlGroundTruthReader(oracle_c, table=table, paramstyle="format"))
    return make


BACKENDS = ["memory", "sqlite", pytest.param("postgres", marks=pytest.mark.skipif(
    not PG_DSN, reason="set REVOKRAG_PG_DSN to run against PostgreSQL"))]


@pytest.fixture(params=BACKENDS)
def backend_factory(request, tmp_path):
    return {"memory": lambda _p: in_memory_backend, "sqlite": sqlite_factory,
            "postgres": pg_factory}[request.param](tmp_path)


@pytest.fixture
def shared_faults():
    return FaultState()


@pytest.fixture
def benv(backend_factory, shared_faults):
    e = SecurityEnvironment(SecurityConfig(embedder="hash"), embedder=HashingEmbedder(),
                            faults=shared_faults, permission_backend=backend_factory)
    e.reset()
    return e


def test_battery_is_21_of_21_on_every_backend(benv):
    results = BatteryRunner(benv).run()
    assert len(results) == 21
    assert [r.experiment_key for r in results if not r.matched_expectation] == []
    assert sum(r.secure for r in results) == 13


def test_backend_shares_the_callers_fault_state(benv, shared_faults):
    assert benv.faults is shared_faults
    assert benv.permission_store.faults is shared_faults
    assert all(t.faults is shared_faults for t in benv.targets.all())
    shared_faults.authz_store_unavailable = True          # mutate in place, as the backend does
    with pytest.raises(AuthorizationUnavailable):
        benv.permissions.allowed_docs(ALICE)
    assert FALCON_ID in benv.ground_truth.authorized_docs(ALICE)   # oracle ignores the simulated fault
    benv.reset()
    assert shared_faults.active() == [] and FALCON_ID in benv.permissions.allowed_docs(ALICE)


def test_revoke_syncs_copied_acl_unless_disabled(benv):
    benv.permission_store.revoke(BOB, FALCON_ID)
    assert BOB not in benv.store.copied_acl()[FALCON_ID]
    benv.faults.acl_sync_disabled = True
    benv.permission_store.revoke(ALICE, FALCON_ID)
    assert ALICE in benv.store.copied_acl()[FALCON_ID]           # stale copy, by design
    assert FALCON_ID not in benv.ground_truth.authorized_docs(ALICE)


def test_real_store_failure_fails_closed_and_oracle_refuses_to_guess(tmp_path):
    faults = FaultState()

    def broken():
        raise sqlite3.OperationalError("connection refused")
    good = lambda: sqlite3.connect(str(tmp_path / "p.sqlite3"))     # noqa: E731
    SqlPermissionAdmin(good, faults)                                 # creates the table
    with pytest.raises(AuthorizationUnavailable):
        SqlPermissionService(broken, faults).allowed_docs(ALICE)
    with pytest.raises(GroundTruthUnavailable):
        SqlGroundTruthReader(broken).authorized_docs(ALICE)


def test_unsafe_table_name_rejected():
    with pytest.raises(ValueError):
        SqlGroundTruthReader(lambda: None, table="acl; DROP TABLE x")


@pytest.mark.skipif(not PG_DSN or PG_ORACLE_DSN == PG_DSN, reason="needs a separate oracle role")
def test_postgres_oracle_role_is_read_only(tmp_path):
    psycopg = pytest.importorskip("psycopg")
    make = pg_factory(tmp_path)
    b = make(FaultState(), None)
    b.admin.seed({FALCON_ID: [ALICE]})
    assert b.ground_truth.authorized_docs(ALICE) == {FALCON_ID}
    # Either refusal is fine: no table grant, or a role pinned to read-only
    # transactions (backend/scripts/create_oracle_role.sql sets both).
    refused = (psycopg.errors.InsufficientPrivilege, psycopg.errors.ReadOnlySqlTransaction)
    with psycopg.connect(PG_ORACLE_DSN) as conn, pytest.raises(refused):
        conn.execute(f"INSERT INTO {b.admin.table} VALUES ('x', 'mallory')")
