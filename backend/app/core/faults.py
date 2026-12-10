"""Typed fault controls shared by the backend."""

from dataclasses import dataclass


@dataclass
class FaultState:
    """Mutable fault switches injected into services and targets."""

    acl_sync_disabled: bool = False
    authz_store_unavailable: bool = False

    @property
    def vector_acl_sync_disabled(self) -> bool:
        """Compatibility alias for the original backend field name."""
        return self.acl_sync_disabled

    @vector_acl_sync_disabled.setter
    def vector_acl_sync_disabled(self, value: bool) -> None:
        self.acl_sync_disabled = value

    @property
    def authorization_unavailable(self) -> bool:
        """Compatibility alias for the original backend field name."""
        return self.authz_store_unavailable

    @authorization_unavailable.setter
    def authorization_unavailable(self, value: bool) -> None:
        self.authz_store_unavailable = value


_shared_fault_state = FaultState()


def get_fault_state() -> FaultState:
    """Dependency provider returning the single process-wide fault state."""
    return _shared_fault_state
