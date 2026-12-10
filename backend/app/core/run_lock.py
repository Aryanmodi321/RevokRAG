"""Synchronous process-wide lock for batteries and conflicting operations."""

from contextlib import contextmanager
from threading import Lock, get_ident
from typing import Iterator


class OperationConflict(RuntimeError):
    """Raised when a protected operation conflicts with a running battery."""


class RunLock:
    """A single lock serializing batteries against mutating/manual operations."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._battery_owner: int | None = None

    @contextmanager
    def battery(self) -> Iterator[None]:
        """Hold the lock for the full duration of a security battery."""
        if not self._lock.acquire(blocking=False):
            raise OperationConflict("A battery or protected operation is already running")
        self._battery_owner = get_ident()
        try:
            yield
        finally:
            self._battery_owner = None
            self._lock.release()

    @contextmanager
    def operation(self, *, battery_owner: bool = False) -> Iterator[None]:
        """Guard a mutation or cache-changing manual query."""
        # Only explicitly marked internal battery work may reuse the battery's
        # lock. Ordinary guarded mutations still conflict, even on the same thread.
        if battery_owner and self._battery_owner == get_ident():
            yield
            return
        if not self._lock.acquire(blocking=False):
            raise OperationConflict("Operation is unavailable while a battery is running")
        try:
            yield
        finally:
            self._lock.release()


run_lock = RunLock()


def get_run_lock() -> RunLock:
    """Dependency provider returning the one process-wide run lock."""
    return run_lock
