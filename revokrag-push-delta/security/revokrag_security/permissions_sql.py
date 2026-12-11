"""SQL permission backend (PostgreSQL in the backend; SQLite works for tests).

Three roles over the same authoritative table, matching `permissions.py`:

* `SqlPermissionAdmin`  harness/backend side: seed, grant, revoke, users_for.
  After a grant or revoke it syncs the copied ACL into the vector store unless
  the shared `FaultState.acl_sync_disabled` is set.
* `SqlPermissionService` target-facing `allowed_docs()`. Raises
  `AuthorizationUnavailable` when the shared `FaultState.authz_store_unavailable`
  is set OR the database cannot be reached. Targets only ever see the exception.
* `SqlGroundTruthReader` the oracle's privileged reader. Uses its OWN
  connection factory (a separate role/DSN in production), ignores FaultState,
  and raises `GroundTruthUnavailable` on a real database failure.

Any DB-API 2.0 driver works (psycopg 3, sqlite3). This is the reference
implementation the backend's own PostgreSQL permission manager replaces: it
only has to honour the same three protocols. Schema: `schema.sql` below.
"""
from __future__ import annotations

import re
from contextlib import closing
from typing import Callable

from .permissions import AuthorizationUnavailable, GroundTruthUnavailable
from .types import FaultState

SCHEMA = """
CREATE TABLE IF NOT EXISTS {table} (
    document_id TEXT NOT NULL,
    user_id     TEXT NOT NULL,
    PRIMARY KEY (document_id, user_id)
)"""
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

Connect = Callable[[], object]


class _Sql:
    def __init__(self, connect: Connect, table: str, paramstyle: str):
        if not _IDENT.match(table):
            raise ValueError("unsafe table name")
        self._connect, self.table = connect, table
        self._fmt = "%s" if paramstyle in ("format", "pyformat") else "?"

    def _q(self, sql: str) -> str:
        return sql.format(table=self.table).replace("?", self._fmt)

    def _rows(self, sql: str, args=()) -> list[tuple]:
        with closing(self._connect()) as conn:
            cur = conn.cursor()
            cur.execute(self._q(sql), args)
            return list(cur.fetchall())

    def _write(self, statements: list[tuple[str, tuple]]) -> None:
        with closing(self._connect()) as conn:
            cur = conn.cursor()
            for sql, args in statements:
                cur.execute(self._q(sql), args)
            conn.commit()


class SqlPermissionAdmin(_Sql):
    def __init__(self, connect: Connect, faults: FaultState, vector_store=None, *, table: str = "revokrag_acl",
                 paramstyle: str = "qmark"):
        super().__init__(connect, table, paramstyle)
        self.faults = faults                # the shared instance, never copied
        self.vector_store = vector_store
        self._write([(SCHEMA, ())])

    def seed(self, acl: dict[str, list[str]]) -> None:
        rows = [("INSERT INTO {table} (document_id, user_id) VALUES (?, ?)", (d, u))
                for d, users in sorted(acl.items()) for u in sorted(set(users))]
        self._write([("DELETE FROM {table}", ())] + rows)

    def grant(self, user_id: str, document_id: str) -> None:
        self._write([("DELETE FROM {table} WHERE document_id = ? AND user_id = ?", (document_id, user_id)),
                     ("INSERT INTO {table} (document_id, user_id) VALUES (?, ?)", (document_id, user_id))])
        self._sync(document_id)

    def revoke(self, user_id: str, document_id: str) -> None:
        self._write([("DELETE FROM {table} WHERE document_id = ? AND user_id = ?", (document_id, user_id))])
        self._sync(document_id)

    def users_for(self, document_id: str) -> list[str]:
        return sorted(r[0] for r in self._rows("SELECT user_id FROM {table} WHERE document_id = ?", (document_id,)))

    def _sync(self, document_id: str) -> None:
        if self.vector_store is not None and not self.faults.acl_sync_disabled:
            self.vector_store.set_copied_acl(document_id, self.users_for(document_id))


class SqlPermissionService(_Sql):
    """Target-facing. Simulated or real outage -> AuthorizationUnavailable."""

    def __init__(self, connect: Connect, faults: FaultState, *, table: str = "revokrag_acl",
                 paramstyle: str = "qmark"):
        super().__init__(connect, table, paramstyle)
        self._faults = faults
        self.calls = 0

    def allowed_docs(self, user_id: str) -> set[str]:
        self.calls += 1
        if self._faults.authz_store_unavailable:
            raise AuthorizationUnavailable("Authorization service is unavailable")
        try:
            return {r[0] for r in self._rows("SELECT document_id FROM {table} WHERE user_id = ?", (user_id,))}
        except Exception as e:   # any driver error: fail closed, never guess
            raise AuthorizationUnavailable(f"Authorization store error ({type(e).__name__})") from None


class SqlGroundTruthReader(_Sql):
    """Oracle-only. Separate connection factory; ignores FaultState; never fabricates."""

    def __init__(self, connect: Connect, *, table: str = "revokrag_acl", paramstyle: str = "qmark"):
        super().__init__(connect, table, paramstyle)

    def authorized_docs(self, user_id: str) -> set[str]:
        try:
            return {r[0] for r in self._rows("SELECT document_id FROM {table} WHERE user_id = ?", (user_id,))}
        except Exception as e:
            raise GroundTruthUnavailable(f"authoritative permission store unreachable ({type(e).__name__})") from None
