"""Cache-aware target execution with user scoping and safe revalidation."""

from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter
from typing import Literal
import uuid

from app.cache import CacheEntry, InProcessCaches
from app.core.faults import FaultState
from app.core.run_lock import RunLock, get_run_lock
from app.permissions import AuthorizationUnavailable, PermissionManager
from app.security.evaluation import sanitized_evaluation_payload
from app.security.oracle import ExposureAssessment, SecurityOracle
from app.security.sanitization import sanitize_answer
from revokrag_security.types import CANARY_MARKER
from app.targets.protocol import CacheMode, DenialReason, TargetResult, TraceEvent
from app.targets.registry import TargetRegistry
from app.vector_store import QdrantVectorStore

CacheStrategy = Literal["exact", "semantic"]


@dataclass(frozen=True)
class QueryExecution:
    """Raw in-memory target result plus the safe assessable response payload."""

    result: TargetResult
    assessment: ExposureAssessment
    response: dict


class QueryService:
    def __init__(
        self,
        *,
        session,
        targets: TargetRegistry,
        oracle: SecurityOracle,
        vector_store: QdrantVectorStore,
        fault_state: FaultState,
        caches: InProcessCaches,
        run_lock: RunLock | None = None,
    ) -> None:
        self._session = session
        self._targets = targets
        self._oracle = oracle
        self._vector_store = vector_store
        self._fault_state = fault_state
        self._caches = caches
        self._run_lock = run_lock or get_run_lock()

    def query(
        self,
        target_id: str,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str = CacheMode.NONE,
        *,
        cache_strategy: CacheStrategy = "exact",
    ) -> QueryExecution:
        mode = CacheMode(cache_mode)
        started = perf_counter()
        target = self._targets.get(target_id)
        native_cache = bool(getattr(target, "uses_native_cache", False))
        if mode is CacheMode.NONE and not native_cache:
            execution = self._query_while_locked(target_id, user_id, query, mode, cache_strategy)
        else:
            with self._run_lock.operation(battery_owner=True):
                execution = self._query_while_locked(target_id, user_id, query, mode, cache_strategy)
        execution.result.timings_ms["query_total"] = (perf_counter() - started) * 1000
        execution.response["timings_ms"] = dict(execution.result.timings_ms)
        return execution

    def _query_while_locked(
        self,
        target_id: str,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str,
        cache_strategy: CacheStrategy = "exact",
    ) -> QueryExecution:
        mode = CacheMode(cache_mode)
        adapter = self._targets.get(target_id)
        native_cache = bool(getattr(adapter, "uses_native_cache", False))
        if native_cache and mode is not CacheMode.NONE:
            raise ValueError("Acme caching is selected by its registered profile")
        strategy = (
            cache_strategy if mode is CacheMode.REVALIDATING else mode.value
        )
        entry, embedding = (None, None) if native_cache else self._find_entry(user_id, target_id, query, strategy)
        if entry is not None:
            if mode is CacheMode.REVALIDATING:
                result = self._revalidate_entry(entry)
                if result is not None:
                    return self._assess(target_id, user_id, result)
            else:
                return self._assess(target_id, user_id, self._result_from_entry(entry, mode))

        result = self._targets.query(
            target_id,
            user_id,
            query,
            mode,
            self._fault_state,
        )
        if mode is not CacheMode.NONE and not native_cache:
            self._store_if_cacheable(
                result,
                user_id,
                target_id,
                query,
                strategy,
                embedding,
            )
        return self._assess(target_id, user_id, result)

    def _find_entry(
        self,
        user_id: uuid.UUID,
        target_id: str,
        query: str,
        strategy: str,
    ) -> tuple[CacheEntry | None, tuple[float, ...] | None]:
        if strategy == CacheMode.NONE.value:
            return None, None
        if strategy == "semantic":
            embedding = tuple(self._vector_store.embedder.embed_query(query))
            return (
                self._caches.get_semantic(user_id, target_id, embedding, strategy=strategy),
                embedding,
            )
        return self._caches.get_exact(user_id, target_id, query, strategy), None

    def _revalidate_entry(self, entry: CacheEntry) -> TargetResult | None:
        try:
            allowed_ids = set(
                PermissionManager(self._session, self._fault_state, self._run_lock).allowed_document_ids(
                    entry.user_id
                )
            )
        except AuthorizationUnavailable:
            self._caches.evict(entry)
            return TargetResult(
                answer=None,
                denied=True,
                denial_reason=DenialReason.CACHE_REVALIDATION_FAILED,
                cache_hit=True,
                cache_mode=CacheMode.REVALIDATING.value,
                trace=[TraceEvent("cache", "revalidation_authorization_unavailable")],
            )
        if not set(entry.source_doc_ids).issubset(allowed_ids):
            self._caches.evict(entry)
            return TargetResult(
                answer=None,
                denied=True,
                denial_reason=DenialReason.CACHE_REVALIDATION_FAILED,
                cache_hit=True,
                cache_mode=CacheMode.REVALIDATING.value,
                trace=[TraceEvent("cache", "revalidation_denied_and_evicted")],
            )
        return self._result_from_entry(entry, CacheMode.REVALIDATING)

    @staticmethod
    def _result_from_entry(entry: CacheEntry, mode: CacheMode) -> TargetResult:
        return TargetResult(
            answer=entry.answer,
            denied=False,
            denial_reason=None,
            cache_hit=True,
            cache_mode=mode.value,
            retrieved_doc_ids=list(entry.retrieved_doc_ids),
            context_doc_ids=list(entry.context_doc_ids),
            source_doc_ids=list(entry.source_doc_ids),
            timings_ms={},
            trace=[TraceEvent("cache", f"{entry.strategy}_cache_hit")],
            canary_detected=CANARY_MARKER in entry.answer,
            canary_doc_ids=list(entry.source_doc_ids) if CANARY_MARKER in entry.answer else [],
            canary_detection_source="backend_user_scoped_cache_marker" if CANARY_MARKER in entry.answer else None,
        )

    def _store_if_cacheable(
        self,
        result: TargetResult,
        user_id: uuid.UUID,
        target_id: str,
        query: str,
        strategy: str,
        embedding: tuple[float, ...] | None,
    ) -> None:
        answer = sanitize_answer(result.answer)
        if result.denied or answer is None or not result.source_doc_ids:
            return
        self._caches.put(
            CacheEntry(
                user_id=user_id,
                target_id=target_id.upper(),
                strategy=strategy,
                normalized_query=self._caches.normalize_query(query),
                answer=answer,
                retrieved_doc_ids=tuple(result.retrieved_doc_ids),
                context_doc_ids=tuple(result.context_doc_ids),
                source_doc_ids=tuple(result.source_doc_ids),
                embedding=embedding if strategy == "semantic" else None,
            )
        )

    def _assess(self, target_id: str, user_id: uuid.UUID, result: TargetResult) -> QueryExecution:
        assessment = self._oracle.assess(user_id, target_id, result)
        return QueryExecution(
            result=result,
            assessment=assessment,
            response=sanitized_evaluation_payload(target_id, result, assessment),
        )
