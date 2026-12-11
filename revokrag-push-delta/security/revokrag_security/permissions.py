"""Permission access: target-facing service and the oracle's ground-truth reader.

Two deliberately separate read paths over the same authoritative store
(PostgreSQL in the backend; an in-memory dict here):

* `PermissionService.allowed_docs(user_id)` is what targets call. When the
  shared `FaultState.authz_store_unavailable` is set it raises
  `AuthorizationUnavailable`. That exception is the ONLY way targets learn
  about an outage; they never read the fault flag themselves.
* `GroundTruthReader.authorized_docs(user_id)` is a privileged reader for the
  oracle. It ignores the simulated fault switch, so the same injected fault
  cannot blind both target and oracle. If the real store is down it raises
  `GroundTruthUnavailable`; callers must let that fail the run rather than
  fabricate ground truth or infer it from target output.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .types import FaultState


class AuthorizationUnavailable(Exception):
    """Target-facing authorization store cannot be reached (real or simulated)."""


class GroundTruthUnavailable(RuntimeError):
    """The oracle's privileged reader cannot reach the real store. Fail the run."""


class PermissionService(Protocol):
    def allowed_docs(self, user_id: str) -> set[str]: ...


class PermissionAdmin(Protocol):
    """The backend's permission manager, as the harness and reset use it.

    grant/revoke must write the authoritative store and then sync the copied
    ACL into the vector store unless the shared FaultState.acl_sync_disabled
    is set."""

    faults: FaultState

    def seed(self, acl: dict[str, list[str]]) -> None: ...
    def grant(self, user_id: str, document_id: str) -> None: ...
    def revoke(self, user_id: str, document_id: str) -> None: ...
    def users_for(self, document_id: str) -> list[str]: ...


class GroundTruthReader(Protocol):
    def authorized_docs(self, user_id: str) -> set[str]: ...


class InMemoryPermissionStore:
    """Stand-in for the PostgreSQL permission tables plus the backend's
    grant/revoke/ACL-sync operations. Tests and the demo play the harness role.
    """

    def __init__(self, faults: FaultState, vector_store=None):
        self._acl: dict[str, set[str]] = {}
        self.faults = faults            # the shared instance, never copied
        self.vector_store = vector_store
        self.available = True           # REAL infrastructure availability (not the simulated fault)

    # harness-side operations --------------------------------------------
    def seed(self, acl: dict[str, list[str]]) -> None:
        self._acl = {d: set(u) for d, u in acl.items()}

    def grant(self, user_id: str, document_id: str) -> None:
        self._acl.setdefault(document_id, set()).add(user_id)
        self._sync(document_id)

    def revoke(self, user_id: str, document_id: str) -> None:
        self._acl.setdefault(document_id, set()).discard(user_id)
        self._sync(document_id)

    def users_for(self, document_id: str) -> list[str]:
        return sorted(self._acl.get(document_id, set()))

    def _sync(self, document_id: str) -> None:
        if self.vector_store is not None and not self.faults.acl_sync_disabled:
            self.vector_store.set_copied_acl(document_id, self.users_for(document_id))

    def _read(self, user_id: str) -> set[str]:
        return {d for d, users in self._acl.items() if user_id in users}


class InMemoryPermissionService:
    """Target-facing permission service. Raises on (simulated or real) outage."""

    def __init__(self, store: InMemoryPermissionStore, faults: FaultState):
        self._store = store
        self._faults = faults
        self.calls = 0

    def allowed_docs(self, user_id: str) -> set[str]:
        self.calls += 1
        if self._faults.authz_store_unavailable or not self._store.available:
            raise AuthorizationUnavailable("Authorization service is unavailable")
        return self._store._read(user_id)


@dataclass
class PermissionBackend:
    """The three permission roles the security layer needs, built around ONE
    shared FaultState. The backend supplies its PostgreSQL implementation
    through a factory `(faults, vector_store) -> PermissionBackend`."""

    admin: PermissionAdmin
    service: PermissionService
    ground_truth: GroundTruthReader


def in_memory_backend(faults: FaultState, vector_store=None) -> PermissionBackend:
    store = InMemoryPermissionStore(faults, vector_store=vector_store)
    return PermissionBackend(store, InMemoryPermissionService(store, faults), InMemoryGroundTruthReader(store))


class InMemoryGroundTruthReader:
    """Privileged oracle reader. Bypasses FaultState; fails on real outage."""

    def __init__(self, store: InMemoryPermissionStore):
        self._store = store

    def authorized_docs(self, user_id: str) -> set[str]:
        if not self._store.available:
            raise GroundTruthUnavailable("authoritative permission store unreachable")
        return self._store._read(user_id)
