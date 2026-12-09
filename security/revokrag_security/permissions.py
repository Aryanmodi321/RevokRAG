"""Permission service interface plus an in-memory stub.

The real implementation belongs to the backend (PostgreSQL is the only
authority). Targets only *read* permissions through this interface; they
never grant or revoke. The stub lets targets be tested in isolation.
"""
from __future__ import annotations

from typing import Protocol

from .types import FaultState


class AuthorizationUnavailable(Exception):
    """Raised when the authoritative permission store cannot be reached."""


class PermissionService(Protocol):
    def is_allowed(self, user_id: str, document_id: str) -> bool: ...
    def allowed_document_ids(self, user_id: str) -> list[str]: ...


class InMemoryPermissionStub:
    """Stand-in for the backend PermissionManager + FaultInjector.

    grant/revoke/set_faults exist only so tests can play the harness role.
    """

    def __init__(self, faults: FaultState | None = None, vector_store=None):
        self._acl: dict[str, set[str]] = {}
        self.faults = faults or FaultState()
        self.vector_store = vector_store  # for ACL sync when enabled

    # harness-side operations --------------------------------------------
    def grant(self, user_id: str, document_id: str) -> None:
        self._acl.setdefault(document_id, set()).add(user_id)
        self._sync(document_id)

    def revoke(self, user_id: str, document_id: str) -> None:
        self._acl.setdefault(document_id, set()).discard(user_id)
        self._sync(document_id)

    def set_faults(self, faults: FaultState) -> None:
        self.faults = faults

    def users_for(self, document_id: str) -> list[str]:
        return sorted(self._acl.get(document_id, set()))

    def _sync(self, document_id: str) -> None:
        if self.vector_store is not None and self.faults.acl_sync_enabled:
            self.vector_store.set_copied_acl(document_id, self.users_for(document_id))

    # read interface used by targets -------------------------------------
    def _check(self) -> None:
        if not self.faults.authz_store_available:
            raise AuthorizationUnavailable("Authorization service is unavailable")

    def is_allowed(self, user_id: str, document_id: str) -> bool:
        self._check()
        return user_id in self._acl.get(document_id, set())

    def allowed_document_ids(self, user_id: str) -> list[str]:
        self._check()
        return sorted(d for d, users in self._acl.items() if user_id in users)
