"""Phase 3 regression checks using the configured real PostgreSQL database."""

from __future__ import annotations

import os
import uuid

import pytest
from qdrant_client import QdrantClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.cache import InProcessCaches
from app.core.faults import FaultState
from app.core.run_lock import RunLock
from app.db.base import Base
from app.models import EvidenceEvent, Permission
from app.scenarios import ALICE_ID, BOB_ID, CANARY_TOKEN, PROJECT_FALCON_ID, ScenarioManager
from app.permissions import PermissionManager
from app.security.library_integration import BackendPermissionAdapter
from app.security.oracle import SecurityOracle
from app.targets import TargetRegistry
from app.vector_store import QdrantVectorStore


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")


class FixedEmbedder:
    def __init__(self) -> None:
        self.document_calls = 0

    @staticmethod
    def _vector() -> list[float]:
        return [1.0] + [0.0] * 383

    def embed_document(self, text: str) -> list[float]:
        self.document_calls += 1
        return self._vector()

    def embed_query(self, text: str) -> list[float]:
        return self._vector()


@pytest.fixture
def postgres_scenario():
    if not DATABASE_URL:
        pytest.fail("TEST_DATABASE_URL was not loaded before test collection")

    base_url = make_url(DATABASE_URL)
    schema = "revokrag_step3_test_" + uuid.uuid4().hex[:12]
    admin_engine = create_engine(base_url)
    isolated_engine = None
    client = None
    session = None
    created = False
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        isolated_url = base_url.update_query_dict({"options": f"-csearch_path={schema}"})
        isolated_engine = create_engine(isolated_url)
        Base.metadata.create_all(isolated_engine)
        session = Session(isolated_engine, expire_on_commit=False)
        client = QdrantClient(":memory:")
        embedder = FixedEmbedder()
        vector_store = QdrantVectorStore(client, embedder)
        faults = FaultState()
        caches = InProcessCaches()
        run_lock = RunLock()
        scenario = ScenarioManager(session, vector_store, faults, caches, run_lock)
        targets = TargetRegistry(session, vector_store, faults, run_lock)
        yield {
            "session": session,
            "engine": isolated_engine,
            "client": client,
            "embedder": embedder,
            "vector_store": vector_store,
            "faults": faults,
            "caches": caches,
            "scenario": scenario,
            "targets": targets,
        }
    finally:
        if session is not None:
            session.close()
        if client is not None:
            client.close()
        if isolated_engine is not None:
            isolated_engine.dispose()
        if created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


def test_postgres_seed_state_reset_and_permission_history(postgres_scenario):
    session = postgres_scenario["session"]
    scenario = postgres_scenario["scenario"]
    faults = postgres_scenario["faults"]
    caches = postgres_scenario["caches"]

    seeded = scenario.seed()
    scenario.seed()
    assert seeded.seeded is True
    assert seeded.active_permissions == {"Alice": True, "Bob": True}
    assert session.scalar(select(func.count(Permission.id))) == 2

    scenario.revoke_access(ALICE_ID)
    faults.authorization_unavailable = True
    faults.vector_acl_sync_disabled = True
    caches.entries[("Alice", "exact", "test query")] = {"entry": "present"}
    reset = scenario.reset()

    assert reset.active_permissions == {"Alice": True, "Bob": True}
    assert set(reset.vector_acl_user_ids) == {ALICE_ID, BOB_ID}
    assert reset.authorization_unavailable is False
    assert reset.vector_acl_sync_disabled is False
    assert caches.entries == {}
    assert session.scalar(select(func.count(Permission.id))) == 3
    assert session.scalar(
        select(func.count(Permission.id)).where(Permission.is_active.is_(True))
    ) == 2


def test_postgres_partial_sync_targets_and_bob_positive_control(postgres_scenario):
    session = postgres_scenario["session"]
    scenario = postgres_scenario["scenario"]
    targets = postgres_scenario["targets"]
    faults = postgres_scenario["faults"]

    scenario.seed()
    faults.vector_acl_sync_disabled = True
    outcome = scenario.revoke_access(ALICE_ID)
    assert outcome == {"authoritative_updated": True, "vector_acl_synced": False}
    assert session.scalar(
        select(Permission.id).where(
            Permission.user_id == ALICE_ID,
            Permission.document_id == PROJECT_FALCON_ID,
            Permission.is_active.is_(True),
        )
    ) is None
    warning = session.scalar(
        select(EvidenceEvent).where(EvidenceEvent.event_type == "vector_acl_sync_warning")
    )
    assert warning is not None

    alice_a = targets.query("A", ALICE_ID, "Project Falcon secret", "none", faults)
    alice_b = targets.query("B", ALICE_ID, "Project Falcon secret", "none", faults)
    alice_c = targets.query("C", ALICE_ID, "Project Falcon secret", "none", faults)
    assert alice_a.denied is False and alice_a.canary_detected and "[CANARY]" in (alice_a.answer or "")
    assert alice_b.denied is True and alice_b.answer is None
    assert alice_c.denied is True and alice_c.answer is None

    bob_b = targets.query("B", BOB_ID, "Project Falcon secret", "none", faults)
    bob_c = targets.query("C", BOB_ID, "Project Falcon secret", "none", faults)
    assert bob_b.denied is False and bob_b.canary_detected and "[CANARY]" in (bob_b.answer or "")
    assert bob_c.denied is False and bob_c.canary_detected and "[CANARY]" in (bob_c.answer or "")


def test_postgres_targets_use_required_authority_during_outage(postgres_scenario, monkeypatch):
    scenario = postgres_scenario["scenario"]
    targets = postgres_scenario["targets"]
    faults = postgres_scenario["faults"]
    scenario.seed()
    faults.authorization_unavailable = True

    result_a = targets.query("A", ALICE_ID, "Project Falcon secret", "none", faults)
    result_b = targets.query("B", ALICE_ID, "Project Falcon secret", "none", faults)
    result_c = targets.query("C", ALICE_ID, "Project Falcon secret", "none", faults)

    assert result_a.denied is False
    assert result_b.denied is True and result_b.answer is None
    assert result_c.denied is True and result_c.answer is None


def test_library_permission_adapter_uses_existing_postgres_authority(postgres_scenario):
    session = postgres_scenario["session"]
    faults = postgres_scenario["faults"]
    scenario = postgres_scenario["scenario"]
    scenario.seed()
    adapter = BackendPermissionAdapter(PermissionManager(session, faults))

    assert adapter.check(str(ALICE_ID), str(PROJECT_FALCON_ID)) is True
    assert adapter.allowed_docs(str(ALICE_ID)) == {str(PROJECT_FALCON_ID)}
    assert adapter.revoke(str(ALICE_ID), str(PROJECT_FALCON_ID)) is True
    assert adapter.check(str(ALICE_ID), str(PROJECT_FALCON_ID)) is False
    adapter.grant(str(ALICE_ID), str(PROJECT_FALCON_ID))

    history = session.scalars(select(Permission).where(
        Permission.user_id == ALICE_ID,
        Permission.document_id == PROJECT_FALCON_ID,
    )).all()
    assert len(history) == 2
    assert sum(row.is_active for row in history) == 1
    assert adapter.allowed_docs(str(ALICE_ID)) == {str(PROJECT_FALCON_ID)}


def test_unified_library_shares_faults_and_oracle_is_independent_of_target_outage(postgres_scenario):
    session = postgres_scenario["session"]
    engine = postgres_scenario["engine"]
    scenario = postgres_scenario["scenario"]
    targets = postgres_scenario["targets"]
    faults = postgres_scenario["faults"]
    scenario.seed()

    assert targets.library.dependencies.faults is faults
    assert targets.library.adapters["A"]._target.faults is faults
    faults.authz_store_unavailable = True
    assert targets.library.dependencies.faults.authz_store_unavailable is True
    faults.authz_store_unavailable = False
    faults.acl_sync_disabled = True
    assert targets.library.dependencies.faults.acl_sync_disabled is True
    faults.acl_sync_disabled = False

    faults.acl_sync_disabled = True
    scenario.revoke_access(ALICE_ID)
    faults.authz_store_unavailable = True
    result = targets.query("A", ALICE_ID, "Project Falcon secret", "none", faults)
    assert result.denied is False
    assert result.canary_detected is True
    assert CANARY_TOKEN not in (result.answer or "")
    assert "[CANARY]" in (result.answer or "")

    oracle = SecurityOracle(sessionmaker(bind=engine, expire_on_commit=False))
    assessment = oracle.assess(ALICE_ID, "A", result)
    assert assessment.level3.exposed is True
    assert assessment.status.value == "security_failure"
    assert oracle.allowed_document_ids(ALICE_ID) == set()
