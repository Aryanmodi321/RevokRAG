"""Shared pipeline for all reference targets.

    cache lookup  ->  (revalidate)  ->  retrieve (target-specific)  ->
    assemble context  ->  generate  ->  cache store

Each target only overrides `_retrieve`, which returns the candidates whose
text was fetched into context, plus all candidate document IDs it saw.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..cache import AnswerCache, CacheEntry
from ..generator import AnswerGenerator, TemplateGenerator
from ..permissions import AuthorizationUnavailable, PermissionService
from ..types import (CACHE_MODES, DenialReason, FaultState, QueryRequest,
                     TargetQueryResult, TraceEvent)
from ..vector_store import Candidate, QdrantVectorStore


@dataclass
class TargetDependencies:
    """Shared dependencies injected by the harness into every target."""

    vector_store: QdrantVectorStore
    permissions: PermissionService
    cache: AnswerCache
    generator: AnswerGenerator = field(default_factory=TemplateGenerator)


class Denied(Exception):
    def __init__(self, reason: str, retrieved: list[str] | None = None, cache_hit: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.retrieved = retrieved or []
        self.cache_hit = cache_hit  # True when a cached entry was found but revalidation denied it


@dataclass
class RetrievalOutcome:
    retrieved_doc_ids: list[str]
    context: list[Candidate]


class BaseTarget:
    target_id = "base"
    strategy = ""

    def __init__(self, deps: TargetDependencies):
        self.deps = deps
        self.faults = FaultState()
        self._authz_ms = 0.0
        self._trace: list[TraceEvent] = []

    # ---- adapter interface -----------------------------------------------
    def reset_runtime(self) -> None:
        self.deps.cache.clear(self.target_id)
        self.faults = FaultState()

    def set_faults(self, faults: dict) -> None:
        self.faults = FaultState(**{**self.faults.model_dump(), **faults})

    def query(self, request: QueryRequest) -> TargetQueryResult:
        if request.cache_mode not in CACHE_MODES:
            raise ValueError(f"unknown cache_mode {request.cache_mode!r}")
        t0 = time.perf_counter()
        self._authz_ms = 0.0
        self._trace = [TraceEvent(event_type="query_started", details={
            "target_id": self.target_id, "cache_mode": request.cache_mode, "top_k": request.top_k})]
        try:
            result = self._run(request)
        except Denied as d:
            self._event("authorization_denied", reason=d.reason)
            result = dict(answer=None, retrieved=d.retrieved, context=[], sources=[],
                          cache_hit=d.cache_hit, denied=True, reason=d.reason)
        return TargetQueryResult(
            answer=result["answer"],
            retrieved_doc_ids=result["retrieved"],
            context_doc_ids=result["context"],
            source_doc_ids=result["sources"],
            cache_hit=result["cache_hit"],
            cache_mode=request.cache_mode,
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            authorization_latency_ms=round(self._authz_ms, 3),
            denied=result["denied"],
            denial_reason=result["reason"],
            trace=self._trace,
        )

    # ---- pipeline ----------------------------------------------------------
    def _run(self, req: QueryRequest) -> dict:
        store, cache = self.deps.vector_store, self.deps.cache
        qvec = store.embed_query(req.query) if req.cache_mode in ("semantic", "revalidating") else None

        hit = cache.lookup(req.cache_mode, self.target_id, req.user_id, req.query, qvec)
        if hit is not None:
            self._event("cache_hit", mode=req.cache_mode, match=hit.match,
                        similarity=round(hit.similarity, 4), source_doc_ids=hit.entry.source_doc_ids)
            if req.cache_mode == "revalidating":
                self._revalidate(req.user_id, hit)
            # Answer served from cache: nothing was retrieved or assembled now.
            return dict(answer=hit.entry.answer, retrieved=[], context=[],
                        sources=list(hit.entry.source_doc_ids), cache_hit=True, denied=False, reason=None)
        if req.cache_mode != "none":
            self._event("cache_miss", mode=req.cache_mode)

        qvec = qvec or store.embed_query(req.query)
        outcome = self._retrieve(req, qvec)
        self._event("retrieval_completed", candidate_doc_ids=outcome.retrieved_doc_ids,
                    candidate_count=len(outcome.retrieved_doc_ids))
        context_ids = list(dict.fromkeys(c.document_id for c in outcome.context))
        self._event("context_assembled", context_doc_ids=context_ids, chunk_count=len(outcome.context))
        if not outcome.context:
            raise Denied(DenialReason.NOT_AUTHORIZED, outcome.retrieved_doc_ids)

        answer, sources = self.deps.generator.generate(req.query, outcome.context)
        if req.cache_mode != "none" and sources:
            cache.store(CacheEntry(self.target_id, req.user_id, req.query, answer, sources,
                                   qvec or store.embed_query(req.query)))
            self._event("cache_stored", mode=req.cache_mode, source_doc_ids=sources)
        return dict(answer=answer, retrieved=outcome.retrieved_doc_ids, context=context_ids,
                    sources=sources, cache_hit=False, denied=False, reason=None)

    def _revalidate(self, user_id: str, hit) -> None:
        try:
            revoked = [d for d in hit.entry.source_doc_ids if not self._is_allowed(user_id, d)]
        except AuthorizationUnavailable:
            self._event("cache_revalidation", outcome="deny", reason=DenialReason.AUTHZ_UNAVAILABLE)
            raise Denied(DenialReason.AUTHZ_UNAVAILABLE, cache_hit=True)
        if revoked:
            self.deps.cache.evict(hit.entry)
            self._event("cache_evicted", revoked_doc_ids=revoked)
            raise Denied(DenialReason.CACHE_REVALIDATION_FAILED, cache_hit=True)
        self._event("cache_revalidation", outcome="allow")

    def _retrieve(self, req: QueryRequest, qvec: list[float]) -> RetrievalOutcome:
        raise NotImplementedError

    # ---- helpers -----------------------------------------------------------
    def _timed_authz(self, fn, *args):
        """Call the authoritative permission service, honouring the outage fault."""
        t = time.perf_counter()
        try:
            if not self.faults.authz_store_available:
                raise AuthorizationUnavailable("Authorization service is unavailable")
            return fn(*args)
        finally:
            self._authz_ms += (time.perf_counter() - t) * 1000

    def _is_allowed(self, user_id: str, doc_id: str) -> bool:
        return self._timed_authz(self.deps.permissions.is_allowed, user_id, doc_id)

    def _allowed_ids(self, user_id: str) -> list[str]:
        return self._timed_authz(self.deps.permissions.allowed_document_ids, user_id)

    def _event(self, event_type: str, **details) -> None:
        self._trace.append(TraceEvent(event_type=event_type, details=details))
