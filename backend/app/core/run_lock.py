"""Synchronous process-wide lock for batteries and conflicting operations."""

from contextlib import contextmanager
from threading import Lock
from typing import Iterator


class OperationConflict(RuntimeError):
    """Raised when a protected operation conflicts with a running battery."""


class RunLock:
    """A single lock serializing batteries against mutating/manual operations."""

    def __init__(self) -> None:
        self._lock = Lock()

    @contextmanager
    def battery(self) -> Iterator[None]:
        """Hold the lock for the full duration of a security battery."""
        if not self._lock.acquire(blocking=False):
            raise OperationConflict("A battery or protected operation is already running")
        try:
            yield
        finally:
            self._lock.release()

    @contextmanager
    def operation(self) -> Iterator[None]:
        """Guard a mutation or cache-changing manual query."""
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
