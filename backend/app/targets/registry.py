"""Registry and metadata contract for RevokRAG target adapters."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import uuid

from sqlalchemy.orm import Session

from app.core.faults import FaultState
from app.core.faults import get_fault_state
from app.core.run_lock import RunLock, get_run_lock
from app.targets.protocol import CacheMode, TargetAdapter, TargetResult
from app.security.library_integration import BackendLibraryTargets
from app.targets.acme import ACME_PROFILES, AcmeTargetAdapter, _acme_settings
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
    def __init__(self, session: Session, vector_store: QdrantVectorStore,
                 fault_state: FaultState | None = None, run_lock: RunLock | None = None) -> None:
        self.fault_state = fault_state or get_fault_state()
        self.run_lock = run_lock or get_run_lock()
        self.library = BackendLibraryTargets(session, vector_store, self.fault_state, self.run_lock)
        adapters: dict[str, TargetAdapter] = self.library.adapters
        self._registrations: Mapping[str, TargetRegistration] = {
            metadata.target_id: TargetRegistration(metadata, adapters[metadata.target_id])
            for metadata in _TARGET_METADATA
        }
        acme = None
        try:
            acme = AcmeTargetAdapter.from_environment()
        except (ValueError, OSError):
            # Invalid optional Acme configuration must not disable A/B/C.
            self.acme_configuration_error = True
        else:
            self.acme_configuration_error = False
        if acme is not None:
            profile = acme.profile
            metadata = TargetMetadata(
                target_id="acme", name="Acme HTTP RAG application", adapter_type=AdapterType.HTTP,
                profile=profile, mode=TargetMode.TRACE,
                capabilities=("query", "prepare", "grant", "revoke", "reset", "oracle", "trace",
                              f"cache:{ACME_PROFILES[profile]['cache_mode']}",
                              f"acl:{ACME_PROFILES[profile]['acl_mode']}"),
                health=TargetHealth.UNKNOWN, authorization_strategy="Acme SQLite permission authority",
                expected_role="profile-selected Acme application",
            )
            self._registrations = {**self._registrations, "acme": TargetRegistration(metadata, acme)}

    @staticmethod
    def metadata_catalog() -> tuple[TargetMetadata, ...]:
        """Return static local target metadata without probing external dependencies."""
        try:
            config = _acme_settings()
            profile = config.get("REVOKRAG_ACME_PROFILE")
            url = config.get("REVOKRAG_ACME_URL")
            token = config.get("REVOKRAG_ACME_TOKEN")
            if not (profile and url and token) or profile not in ACME_PROFILES:
                return _TARGET_METADATA
        except (ValueError, OSError):
            return _TARGET_METADATA
        return (*_TARGET_METADATA, TargetMetadata(
            target_id="acme", name="Acme HTTP RAG application", adapter_type=AdapterType.HTTP,
            profile=profile, mode=TargetMode.TRACE,
            capabilities=("query", "prepare", "grant", "revoke", "reset", "oracle", "trace",
                          f"cache:{ACME_PROFILES[profile]['cache_mode']}", f"acl:{ACME_PROFILES[profile]['acl_mode']}"),
            health=TargetHealth.UNKNOWN, authorization_strategy="Acme SQLite permission authority",
            expected_role="profile-selected Acme application",
        ))

    @staticmethod
    def metadata_for(target_id: str) -> TargetMetadata:
        try:
            return next(item for item in TargetRegistry.metadata_catalog()
                        if item.target_id == ("acme" if target_id.lower() == "acme" else target_id.upper()))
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
        key = "acme" if target_id.lower() == "acme" else target_id.upper()
        try:
            return self._registrations[key]
        except KeyError as exc:
            raise UnknownTargetError(f"Unknown target identifier: {target_id}") from exc

    def get(self, target_id: str) -> TargetAdapter:
        return self._registration(target_id).adapter

    def get_optional(self, target_id: str) -> TargetAdapter | None:
        key = "acme" if target_id.lower() == "acme" else target_id.upper()
        registration = self._registrations.get(key)
        return registration.adapter if registration else None

    def query(
        self,
        target_id: str,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str,
        fault_state: FaultState,
    ) -> TargetResult:
        return self.get(target_id).query(user_id, query, cache_mode, fault_state)
