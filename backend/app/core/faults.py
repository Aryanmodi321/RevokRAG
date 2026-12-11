"""The backend and security library share one canonical fault contract."""

from revokrag_security.types import FaultState


_shared_fault_state = FaultState()


def get_fault_state() -> FaultState:
    """Dependency provider returning the single process-wide fault state."""
    return _shared_fault_state
