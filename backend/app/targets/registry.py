"""Registry for the three deterministic RAG target implementations."""

from collections.abc import Mapping
import uuid

from sqlalchemy.orm import Session

from app.core.faults import FaultState
from app.targets.implementations import PostFilterTarget, PreFilterTarget, StaleAclTarget
from app.targets.protocol import CacheMode, TargetAdapter, TargetResult
from app.vector_store import QdrantVectorStore


class UnknownTargetError(ValueError):
    """Raised when a target ID is not registered."""


class TargetRegistry:
    def __init__(self, session: Session, vector_store: QdrantVectorStore) -> None:
        self._targets: Mapping[str, TargetAdapter] = {
            "A": StaleAclTarget(session, vector_store),
            "B": PreFilterTarget(session, vector_store),
            "C": PostFilterTarget(session, vector_store),
        }

    @property
    def target_ids(self) -> tuple[str, ...]:
        return tuple(self._targets)

    def get(self, target_id: str) -> TargetAdapter:
        try:
            return self._targets[target_id.upper()]
        except KeyError as exc:
            raise UnknownTargetError(f"Unknown target identifier: {target_id}") from exc

    def query(
        self,
        target_id: str,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str,
        fault_state: FaultState,
    ) -> TargetResult:
        return self.get(target_id).query(user_id, query, cache_mode, fault_state)
