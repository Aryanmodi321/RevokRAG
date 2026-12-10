"""Registry and metadata contract for RevokRAG target adapters."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import uuid

from sqlalchemy.orm import Session

from app.core.faults import FaultState
from app.targets.implementations import PostFilterTarget, PreFilterTarget, StaleAclTarget
from app.targets.protocol import CacheMode, TargetAdapter, TargetResult
from app.vector_store import QdrantVectorStore


class UnknownTargetError(ValueError):
    """Raised when a target ID is not registered."""


class AdapterType(StrEnum):
    REFERENCE = "reference"
    HTTP = "http"


class TargetMode(StrEnum):
    BLACK_BOX = "black-box"
    TRACE = "trace"


class TargetHealth(StrEnum):
    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class TargetMetadata:
    target_id: str
    name: str
    adapter_type: AdapterType
    profile: str | None
    mode: TargetMode
    capabilities: tuple[str, ...]
    health: TargetHealth
    authorization_strategy: str
    expected_role: str


@dataclass(frozen=True)
class TargetRegistration:
    metadata: TargetMetadata
    adapter: TargetAdapter


_TARGET_METADATA: tuple[TargetMetadata, ...] = (
    TargetMetadata(
        target_id="A",
        name="Vulnerable stale ACL baseline",
        adapter_type=AdapterType.REFERENCE,
        profile=None,
        mode=TargetMode.TRACE,
        capabilities=("query", "trace", "copied_acl"),
        health=TargetHealth.UNKNOWN,
        authorization_strategy="Copied Qdrant ACL",
        expected_role="vulnerable baseline",
    ),
    TargetMetadata(
        target_id="B",
        name="Secure pre-filter",
        adapter_type=AdapterType.REFERENCE,
        profile=None,
        mode=TargetMode.TRACE,
        capabilities=("query", "trace", "current_authority_prefilter"),
        health=TargetHealth.UNKNOWN,
        authorization_strategy="PostgreSQL authorization before vector search",
        expected_role="secure control",
    ),
    TargetMetadata(
        target_id="C",
        name="Secure post-filter",
        adapter_type=AdapterType.REFERENCE,
        profile=None,
        mode=TargetMode.TRACE,
        capabilities=("query", "trace", "current_authority_postfilter"),
        health=TargetHealth.UNKNOWN,
        authorization_strategy="PostgreSQL authorization before chunk fetch",
        expected_role="secure control",
    ),
)


class TargetRegistry:
    def __init__(self, session: Session, vector_store: QdrantVectorStore) -> None:
        adapters: dict[str, TargetAdapter] = {
            "A": StaleAclTarget(session, vector_store),
            "B": PreFilterTarget(session, vector_store),
            "C": PostFilterTarget(session, vector_store),
        }
        self._registrations: Mapping[str, TargetRegistration] = {
            metadata.target_id: TargetRegistration(metadata, adapters[metadata.target_id])
            for metadata in _TARGET_METADATA
        }

    @staticmethod
    def metadata_catalog() -> tuple[TargetMetadata, ...]:
        """Return static local target metadata without probing external dependencies."""
        return _TARGET_METADATA

    @staticmethod
    def metadata_for(target_id: str) -> TargetMetadata:
        try:
            return next(item for item in _TARGET_METADATA if item.target_id == target_id.upper())
        except StopIteration as exc:
            raise UnknownTargetError(f"Unknown target identifier: {target_id}") from exc

    @property
    def target_ids(self) -> tuple[str, ...]:
        return tuple(self._registrations)

    @property
    def registrations(self) -> tuple[TargetRegistration, ...]:
        """Registered targets in stable order; no unavailable integrations are implied."""
        return tuple(self._registrations.values())

    def get_metadata(self, target_id: str) -> TargetMetadata:
        return self.metadata_for(target_id)

    def _registration(self, target_id: str) -> TargetRegistration:
        try:
            return self._registrations[target_id.upper()]
        except KeyError as exc:
            raise UnknownTargetError(f"Unknown target identifier: {target_id}") from exc

    def get(self, target_id: str) -> TargetAdapter:
        return self._registration(target_id).adapter

    def query(
        self,
        target_id: str,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str,
        fault_state: FaultState,
    ) -> TargetResult:
        return self.get(target_id).query(user_id, query, cache_mode, fault_state)
