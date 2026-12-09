"""Typed fault controls shared by the backend."""

from dataclasses import dataclass


@dataclass
class FaultState:
    """Mutable fault switches injected into services and targets."""

    authorization_unavailable: bool = False
    vector_acl_sync_disabled: bool = False


_shared_fault_state = FaultState()


def get_fault_state() -> FaultState:
    """Dependency provider returning the single process-wide fault state."""
    return _shared_fault_state
