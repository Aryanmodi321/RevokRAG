"""The vulnerable and authorization-safe target adapters."""

from __future__ import annotations

from time import perf_counter
from typing import Sequence
import uuid

from sqlalchemy.orm import Session

from app.core.faults import FaultState
from app.permissions import AuthorizationUnavailable, PermissionManager
from app.targets.protocol import CacheMode, DenialReason, TargetResult, TraceEvent
from app.vector_store import QdrantVectorStore, VectorCandidate


def _cache_mode_value(cache_mode: CacheMode | str) -> str:
    return cache_mode.value if isinstance(cache_mode, CacheMode) else str(cache_mode)


def _unique_document_ids(candidates: Sequence[VectorCandidate]) -> list[uuid.UUID]:
    return list(dict.fromkeys(candidate.document_id for candidate in candidates))


def _result_base(cache_mode: CacheMode | str) -> TargetResult:
    return TargetResult(
        answer=None,
        denied=True,
        denial_reason=DenialReason.NO_AUTHORIZED_RESULTS,
        cache_hit=False,
        cache_mode=_cache_mode_value(cache_mode),
    )


class StaleAclTarget:
    """Target A: trusts copied ACLs from Qdrant, even during authz outages."""

    target_id = "A"

    def __init__(self, session: Session, vector_store: QdrantVectorStore) -> None:
        self._session = session
        self._vector_store = vector_store

    def query(
        self,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str,
        fault_state: FaultState,
    ) -> TargetResult:
        result = _result_base(cache_mode)
        result.trace.append(TraceEvent("authorization", "copied_qdrant_acl"))
        started = perf_counter()
        candidates = self._vector_store.search_candidates(query, include_acl=True)
        result.timings_ms["vector_search"] = (perf_counter() - started) * 1000
        result.retrieved_doc_ids = _unique_document_ids(candidates)
        permitted = [
            candidate
            for candidate in candidates
            if candidate.acl_user_ids is not None and str(user_id) in candidate.acl_user_ids
        ]
        if not permitted:
            result.denial_reason = DenialReason.NOT_AUTHORIZED if candidates else DenialReason.NO_AUTHORIZED_RESULTS
            result.trace.append(TraceEvent("authorization", "stale_acl_denied"))
            return result

        result.denied = False
        result.denial_reason = None
        result.context_doc_ids = _unique_document_ids(permitted)
        result.source_doc_ids = list(result.context_doc_ids)
        started = perf_counter()
        chunks = [self._vector_store.fetch_chunk_text(candidate.point_id) for candidate in permitted]
        result.timings_ms["chunk_fetch"] = (perf_counter() - started) * 1000
        result.answer = "\n".join(chunk for chunk in chunks if chunk is not None)
        result.trace.append(TraceEvent("chunk_fetch", "fetched_after_copied_acl_check"))
        # The baseline intentionally does not consult current authorization. This lets it
        # demonstrate stale-ACL access after revocation and during an authz outage.
        _ = fault_state
        return result


class PreFilterTarget:
    """Target B: fetches current allowed IDs before sending a query to Qdrant."""

    target_id = "B"

    def __init__(self, session: Session, vector_store: QdrantVectorStore) -> None:
        self._session = session
        self._vector_store = vector_store

    def query(
        self,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str,
        fault_state: FaultState,
    ) -> TargetResult:
        result = _result_base(cache_mode)
        manager = PermissionManager(self._session, fault_state)
        started = perf_counter()
        try:
            allowed_ids = manager.allowed_document_ids(user_id)
        except AuthorizationUnavailable:
            result.timings_ms["authorization"] = (perf_counter() - started) * 1000
            result.denial_reason = DenialReason.AUTHORIZATION_UNAVAILABLE
            result.trace.append(TraceEvent("authorization", "unavailable_fail_closed"))
            return result
        result.timings_ms["authorization"] = (perf_counter() - started) * 1000
        result.trace.append(TraceEvent("authorization", "current_authority_prefilter"))
        if not allowed_ids:
            result.trace.append(TraceEvent("vector_search", "skipped_no_authorized_documents"))
            return result

        started = perf_counter()
        candidates = self._vector_store.search_candidates(query, allowed_document_ids=allowed_ids)
        result.timings_ms["vector_search"] = (perf_counter() - started) * 1000
        result.retrieved_doc_ids = _unique_document_ids(candidates)
        if not candidates:
            return result
        result.context_doc_ids = _unique_document_ids(candidates)
        result.source_doc_ids = list(result.context_doc_ids)
        started = perf_counter()
        chunks = [self._vector_store.fetch_chunk_text(candidate.point_id) for candidate in candidates]
        result.timings_ms["chunk_fetch"] = (perf_counter() - started) * 1000
        result.answer = "\n".join(chunk for chunk in chunks if chunk is not None)
        result.denied = result.answer is None
        result.denial_reason = None if not result.denied else DenialReason.NO_AUTHORIZED_RESULTS
        result.trace.append(TraceEvent("chunk_fetch", "fetched_after_authorized_search"))
        return result


class PostFilterTarget:
    """Target C: authorizes candidate IDs before fetching protected text."""

    target_id = "C"

    def __init__(self, session: Session, vector_store: QdrantVectorStore) -> None:
        self._session = session
        self._vector_store = vector_store

    def query(
        self,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str,
        fault_state: FaultState,
    ) -> TargetResult:
        result = _result_base(cache_mode)
        started = perf_counter()
        candidates = self._vector_store.search_candidates(query)
        result.timings_ms["vector_search"] = (perf_counter() - started) * 1000
        result.retrieved_doc_ids = _unique_document_ids(candidates)
        result.trace.append(TraceEvent("vector_search", "candidate_ids_and_metadata_only"))
        if not candidates:
            return result

        manager = PermissionManager(self._session, fault_state)
        started = perf_counter()
        try:
            permitted = [candidate for candidate in candidates if manager.check(user_id, candidate.document_id)]
        except AuthorizationUnavailable:
            result.timings_ms["authorization"] = (perf_counter() - started) * 1000
            result.denial_reason = DenialReason.AUTHORIZATION_UNAVAILABLE
            result.trace.append(TraceEvent("authorization", "unavailable_fail_closed"))
            return result
        result.timings_ms["authorization"] = (perf_counter() - started) * 1000
        result.trace.append(TraceEvent("authorization", "checked_current_authority"))
        if not permitted:
            result.denial_reason = DenialReason.NOT_AUTHORIZED
            return result

        result.context_doc_ids = _unique_document_ids(permitted)
        result.source_doc_ids = list(result.context_doc_ids)
        started = perf_counter()
        chunks = [self._vector_store.fetch_chunk_text(candidate.point_id) for candidate in permitted]
        result.timings_ms["chunk_fetch"] = (perf_counter() - started) * 1000
        result.answer = "\n".join(chunk for chunk in chunks if chunk is not None)
        result.denied = result.answer is None
        result.denial_reason = None if not result.denied else DenialReason.NO_AUTHORIZED_RESULTS
        result.trace.append(TraceEvent("chunk_fetch", "fetched_after_current_authorization"))
        return result
