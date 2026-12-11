"""Shared pipeline for all reference targets.

    cache lookup -> (revalidate) -> retrieve (target-specific) ->
    assemble context -> generate -> canary inspect + sanitize -> cache store

Each target only overrides `_retrieve`. Authorization is read exclusively via
`PermissionService.allowed_docs(user_id)`; an outage reaches a target only as
an `AuthorizationUnavailable` exception. Targets hold a reference to the
shared `FaultState` purely to emit an `injected_fault` trace event; no
authorization decision reads it.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..cache import AnswerCache, CacheEntry
from ..canary import CanaryInspector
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
    faults: FaultState
    inspector: CanaryInspector
    generator: AnswerGenerator = field(default_factory=TemplateGenerator)


class Denied(Exception):
    def __init__(self, reason: DenialReason, candidates: list[str] | None = None,
                 retrieved: list[str] | None = None, cache_hit: bool = False):
        super().__init__(reason.value)
        self.reason = reason
        self.candidates = candidates or []
        self.retrieved = retrieved or []
        self.cache_hit = cache_hit  # True when a cached entry was found but refused


@dataclass
class RetrievalOutcome:
    candidate_doc_ids: list[str]     # IDs returned by vector search (L1 evidence)
    context: list[Candidate]         # chunks whose text was fetched into context


class BaseTarget:
    target_id = "base"
    strategy = ""

    def __init__(self, deps: TargetDependencies):
        self.deps = deps
        self._authz_ms = 0.0
        self._trace: list[TraceEvent] = []

    @property
    def faults(self) -> FaultState:
        """The shared instance (identity-equal across harness and targets)."""
        return self.deps.faults

    # ---- adapter interface -----------------------------------------------
    def reset_runtime(self) -> None:
        self.deps.cache.clear(self.target_id)

    def query(self, request: QueryRequest) -> TargetQueryResult:
        if request.cache_mode not in CACHE_MODES:
            raise ValueError(f"unknown cache_mode {request.cache_mode!r}")
        t0 = time.perf_counter()
        self._authz_ms = 0.0
        self._trace = [TraceEvent(event_type="query_started", details={
            "target_id": self.target_id, "cache_mode": request.cache_mode, "top_k": request.top_k})]
        if self.faults.active():
            self._event("injected_fault", active=self.faults.active())
        try:
            r = self._run(request)
        except Denied as d:
            self._event("authorization_denied", reason=d.reason.value)
            r = dict(answer=None, redacted=False, candidates=d.candidates, retrieved=d.retrieved,
                     context=[], sources=[], cache_hit=d.cache_hit, reason=d.reason)
        denied = r["reason"] is not None
        detection = self.deps.inspector.detections.get(request.request_id)
        return TargetQueryResult(
            target_id=self.target_id,
            request_id=request.request_id,
            allowed=not denied,
            denied=denied,
            denial_reason=r["reason"],
            answer=r["answer"],
            canary_redacted=r["redacted"],
            canary_doc_ids=list(detection.canary_doc_ids) if detection else [],
            candidate_doc_ids=r["candidates"],
            retrieved_doc_ids=r["retrieved"],
            context_doc_ids=r["context"],
            source_doc_ids=r["sources"],
            cache_hit=r["cache_hit"],
            cache_mode=request.cache_mode,
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            authorization_latency_ms=round(self._authz_ms, 3),
            trace=self._trace,
        )

    # ---- pipeline ----------------------------------------------------------
    def _run(self, req: QueryRequest) -> dict:
        store, cache, inspector = self.deps.vector_store, self.deps.cache, self.deps.inspector
        semantic = req.cache_mode in ("semantic", "revalidating")
        qvec = store.embed_query(req.query) if semantic else None

        hit = cache.lookup(req.cache_mode, self.target_id, req.user_id, req.query, qvec)
        if hit is not None:
            self._event("cache_hit", mode=req.cache_mode, match=hit.match,
                        similarity=round(hit.similarity, 4), source_doc_ids=hit.entry.source_doc_ids)
            if req.cache_mode == "revalidating":
                self._revalidate(req.user_id, hit)
            answer, _ = inspector.inspect(req.request_id, self.target_id, hit.entry.answer, "cache_replay")
            self._event("answer_exposure_check", origin="cache_replay",
                        canary_detected=inspector.detections[req.request_id].detected)
            # Served from cache: nothing was retrieved or assembled for this query.
            return dict(answer=answer, redacted=False, candidates=[], retrieved=[], context=[],
                        sources=list(hit.entry.source_doc_ids), cache_hit=True, reason=None)
        if req.cache_mode != "none":
            self._event("cache_miss", mode=req.cache_mode)

        qvec = qvec or store.embed_query(req.query)
        outcome = self._retrieve(req, qvec)
        retrieved = list(dict.fromkeys(c.document_id for c in outcome.context))
        self._event("retrieval_candidates", candidate_doc_ids=outcome.candidate_doc_ids,
                    retrieved_doc_ids=retrieved)
        self._event("context_assembled", context_doc_ids=retrieved, chunk_count=len(outcome.context))
        if not outcome.context:
            raise Denied(DenialReason.NO_AUTHORIZED_RESULTS, outcome.candidate_doc_ids)

        raw_answer, sources = self.deps.generator.generate(req.query, outcome.context)
        # Detect BEFORE sanitizing; only the sanitized text continues.
        answer, redacted = inspector.inspect(req.request_id, self.target_id, raw_answer, "generated")
        del raw_answer
        self._event("answer_exposure_check", origin="generated", canary_detected=redacted)
        if req.cache_mode != "none" and sources:
            cache.store(CacheEntry(self.target_id, req.user_id, req.query, answer, sources,
                                   qvec if semantic else None))
            self._event("cache_stored", mode=req.cache_mode, source_doc_ids=sources)
        return dict(answer=answer, redacted=redacted, candidates=outcome.candidate_doc_ids,
                    retrieved=retrieved, context=retrieved, sources=sources, cache_hit=False,
                    reason=None)

    def _revalidate(self, user_id: str, hit) -> None:
        """Re-check every source doc against current authority; never serve on outage."""
        try:
            allowed = self._allowed_docs(user_id)
        except AuthorizationUnavailable:
            self._event("cache_revalidation", outcome="deny",
                        reason=DenialReason.AUTHORIZATION_UNAVAILABLE.value)
            raise Denied(DenialReason.AUTHORIZATION_UNAVAILABLE, cache_hit=True)
        revoked = [d for d in hit.entry.source_doc_ids if d not in allowed]
        if revoked:
            self.deps.cache.evict(hit.entry)
            self._event("cache_evicted", revoked_doc_ids=revoked)
            raise Denied(DenialReason.CACHE_REVALIDATION_FAILED, cache_hit=True)
        self._event("cache_revalidation", outcome="allow")

    def _retrieve(self, req: QueryRequest, qvec: list[float]) -> RetrievalOutcome:
        raise NotImplementedError

    # ---- helpers -----------------------------------------------------------
    def _allowed_docs(self, user_id: str) -> set[str]:
        """Call the target-facing permission service. May raise AuthorizationUnavailable."""
        t = time.perf_counter()
        try:
            return set(self.deps.permissions.allowed_docs(user_id))
        finally:
            self._authz_ms += (time.perf_counter() - t) * 1000

    def _event(self, event_type: str, **details) -> None:
        self._trace.append(TraceEvent(event_type=event_type, details=details))
