"""Adapters from the security library to the backend-owned services.

The backend owns PostgreSQL, Qdrant, scenario state and manual-query caches.
This module gives library A/B/C targets narrow adapters to those existing
services; it creates no database, Qdrant client, permission store, or cache.
"""
from __future__ import annotations

import json
import uuid

from revokrag_security.canary import CanaryInspector
from revokrag_security.permissions import AuthorizationUnavailable as LibraryAuthorizationUnavailable
from revokrag_security.targets import TargetDependencies as LibraryTargetDependencies
from revokrag_security.targets import TargetRegistry as LibraryTargetRegistry
from revokrag_security.types import CANARY_MARKER, FaultState, QueryRequest as LibraryQueryRequest
from revokrag_security.vector_store import Candidate as LibraryCandidate

from app.core.run_lock import RunLock
from app.permissions import AuthorizationUnavailable, PermissionManager
from app.scenarios import CANARY_TOKEN, PROJECT_FALCON_ID
from app.targets.protocol import CacheMode, DenialReason, TargetResult, TraceEvent
from app.vector_store import QdrantVectorStore


class BackendPermissionAdapter:
    """String-ID library interface backed only by the existing UUID manager."""

    def __init__(self, manager: PermissionManager) -> None:
        self.manager = manager

    @staticmethod
    def _uuid(value: str) -> uuid.UUID:
        try:
            return uuid.UUID(value)
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Library permission IDs must be UUID strings") from None

    def allowed_docs(self, user_id: str) -> set[str]:
        try:
            return {str(value) for value in self.manager.allowed_document_ids(self._uuid(user_id))}
        except AuthorizationUnavailable as exc:
            raise LibraryAuthorizationUnavailable("Authorization service is unavailable") from exc

    def grant(self, user_id: str, document_id: str) -> None:
        try:
            self.manager.grant(self._uuid(user_id), self._uuid(document_id))
        except AuthorizationUnavailable as exc:
            raise LibraryAuthorizationUnavailable("Authorization service is unavailable") from exc

    def revoke(self, user_id: str, document_id: str) -> bool:
        try:
            return self.manager.revoke(self._uuid(user_id), self._uuid(document_id)) is not None
        except AuthorizationUnavailable as exc:
            raise LibraryAuthorizationUnavailable("Authorization service is unavailable") from exc

    def check(self, user_id: str, document_id: str) -> bool:
        try:
            return self.manager.check(self._uuid(user_id), self._uuid(document_id))
        except AuthorizationUnavailable as exc:
            raise LibraryAuthorizationUnavailable("Authorization service is unavailable") from exc


class BackendVectorStoreAdapter:
    """Security-library retrieval API over the backend's existing Qdrant client."""

    def __init__(self, vector_store: QdrantVectorStore) -> None:
        self.backend_store = vector_store

    def embed_query(self, query: str) -> list[float]:
        return self.backend_store.embedder.embed_query(query)

    def search(self, query_vector: list[float], top_k: int, *, acl_user: str | None = None,
               document_ids: list[str] | None = None, with_text: bool = True,
               fetched_for: str | None = None) -> list[LibraryCandidate]:
        allowed = None if document_ids is None else [uuid.UUID(value) for value in document_ids]
        candidates = self.backend_store.search_candidates_by_vector(
            query_vector, allowed_document_ids=allowed, include_acl=acl_user is not None, limit=top_k,
        )
        if acl_user is not None:
            candidates = [c for c in candidates if c.acl_user_ids and acl_user in c.acl_user_ids]
        mapped = [LibraryCandidate(str(c.point_id), str(c.document_id), c.score) for c in candidates]
        return self.fetch_text(mapped, fetched_for=fetched_for) if with_text else mapped

    def fetch_text(self, candidates: list[LibraryCandidate], fetched_for: str | None = None) -> list[LibraryCandidate]:
        del fetched_for  # The backend store does not retain chunk-text fetch logs.
        return [
            LibraryCandidate(
                candidate.chunk_id,
                candidate.document_id,
                candidate.score,
                self.backend_store.fetch_chunk_text(candidate.chunk_id),
            )
            for candidate in candidates
        ]


class BackendOwnedCacheAdapter:
    """No-op library cache: QueryService owns all live cache reads/writes."""

    semantic_threshold = 0.90
    ttl_s = None

    def clear(self, target_id: str | None = None) -> None:
        del target_id

    def lookup(self, mode, target_id, user_id, query, query_embedding):
        del mode, target_id, user_id, query, query_embedding
        return None

    def store(self, entry) -> None:
        del entry

    def evict(self, entry) -> None:
        del entry


class LibraryTargetAdapter:
    """Preserve backend target IDs/result shape around a library target."""

    def __init__(self, target_id: str, target, inspector: CanaryInspector, faults: FaultState) -> None:
        self.target_id = target_id
        self._target = target
        self._inspector = inspector
        self._faults = faults

    def query(self, user_id: uuid.UUID, query: str, cache_mode: CacheMode | str,
              fault_state: FaultState) -> TargetResult:
        if fault_state is not self._faults:
            raise RuntimeError("A/B/C query received a different shared fault state")
        mode = cache_mode.value if isinstance(cache_mode, CacheMode) else str(cache_mode)
        result = self._target.query(LibraryQueryRequest(
            user_id=str(user_id), query=query, cache_mode=mode,
        ))
        detection = self._inspector.detections.get(result.request_id)
        detected = bool(detection and detection.detected) or result.canary_redacted
        canary_doc_ids = list(detection.canary_doc_ids) if detection else list(result.canary_doc_ids)
        trace = [
            TraceEvent(event.event_type, json.dumps(event.details, sort_keys=True, separators=(",", ":")))
            for event in result.trace
        ]
        denial = DenialReason(result.denial_reason.value) if result.denial_reason else None
        return TargetResult(
            # Preserve the backend's existing API contract: protected answers
            # collapse to the marker even though the library has already
            # replaced the literal canary in its own output.
            answer=CANARY_MARKER if detected else result.answer,
            denied=result.denied,
            denial_reason=denial,
            cache_hit=result.cache_hit,
            cache_mode=result.cache_mode,
            retrieved_doc_ids=[uuid.UUID(value) for value in result.candidate_doc_ids],
            context_doc_ids=[uuid.UUID(value) for value in result.context_doc_ids],
            source_doc_ids=[uuid.UUID(value) for value in result.source_doc_ids],
            timings_ms={"target": result.latency_ms, "authorization": result.authorization_latency_ms},
            trace=trace,
            canary_detected=detected,
            canary_doc_ids=[uuid.UUID(value) for value in canary_doc_ids],
            canary_detection_source="security_library_canary_inspector" if detected else None,
        )

    def reset_runtime(self) -> None:
        self._target.reset_runtime()


class BackendLibraryTargets:
    """One library target registry over backend PostgreSQL, fault and Qdrant state."""

    def __init__(self, session, vector_store: QdrantVectorStore, faults: FaultState,
                 run_lock: RunLock | None = None) -> None:
        manager = PermissionManager(session, faults, run_lock)
        self.permissions = BackendPermissionAdapter(manager)
        self.vector_store = BackendVectorStoreAdapter(vector_store)
        self.cache = BackendOwnedCacheAdapter()
        self.inspector = CanaryInspector({str(PROJECT_FALCON_ID): CANARY_TOKEN})
        self.dependencies = LibraryTargetDependencies(
            vector_store=self.vector_store,
            permissions=self.permissions,
            cache=self.cache,
            faults=faults,
            inspector=self.inspector,
        )
        self.registry = LibraryTargetRegistry(self.dependencies)
        self.adapters = {
            "A": LibraryTargetAdapter("A", self.registry.get("target-a"), self.inspector, faults),
            "B": LibraryTargetAdapter("B", self.registry.get("target-b"), self.inspector, faults),
            "C": LibraryTargetAdapter("C", self.registry.get("target-c"), self.inspector, faults),
        }

    def close(self) -> None:
        self.inspector.clear()