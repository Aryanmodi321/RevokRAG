"""In-process audit adapter for reference targets A, B and C.

Lets the same probe loop and diagnosis that audit a remote target over HTTP
run against the reference targets with a seeded fault, so diagnosis can be
validated against a known ground truth. It returns the same response models,
`Evidence` and `Provenance` as `HttpTargetAdapter`.

Each adapter owns a private `SecurityEnvironment` (hashing embedder, embedded
Qdrant), so it never touches the environment the 21-experiment battery uses.

The target is treated as a black box: the scenario canary is random per run
and is NOT registered with the target's own canary inspector, so the answer
reaches the auditor as a user would see it. The auditor's detector checks it
first and keeps only sanitized text. The target's in-memory cache may hold
the scenario canary until `reset()`; nothing is written to disk.

Seeded faults (`InProcessProfile`):
  acl_sync      "on" (copied ACL updated at once), "off" (never), "lag" (after
                `acl_sync_lag_s`, applied lazily on the next call)
  cache_mode    none | exact | semantic | revalidating, optional `cache_ttl_s`
  authz_outage  fault toggle: the target-facing permission service raises
                AuthorizationUnavailable (shared FaultState flag)
`generation_delay_ms` adds a fixed delay to fresh generation, standing in for
an LLM call. It is disclosed in `reported_config` and every report.
"""
from __future__ import annotations

import hashlib
import json
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass
from typing import Callable

from ..config import SecurityConfig
from ..embeddings import HashingEmbedder
from ..environment import SecurityEnvironment
from ..types import CACHE_MODES, TARGET_IDS, QueryRequest
from ..vector_store import SourceDocument
from .base import REQUIRED_OPS
from .http_adapter import (AckOut, AdapterError, CapabilitiesOut, HealthOut, QueryOut,
                           TargetHTTPError, TraceOut)
from .provenance import Evidence, Provenance

CONTRACT = "revokrag-adapter/0"


@dataclass(frozen=True)
class InProcessProfile:
    target_id: str
    cache_mode: str = "none"
    acl_sync: str = "on"
    acl_sync_lag_s: float = 0.0
    cache_ttl_s: float | None = None
    semantic_threshold: float = 0.70
    generation_delay_ms: float = 0.0
    expose_traces: bool = False
    supports_outage: bool = True

    def __post_init__(self):
        if self.target_id not in TARGET_IDS:
            raise ValueError(f"unknown target {self.target_id!r}")
        if self.cache_mode not in CACHE_MODES:
            raise ValueError(f"unknown cache_mode {self.cache_mode!r}")
        if self.acl_sync not in ("on", "off", "lag"):
            raise ValueError(f"unknown acl_sync {self.acl_sync!r}")


class _DelayedGenerator:
    def __init__(self, inner, delay_ms: float, sleep=time.sleep):
        self.inner, self.delay_s, self._sleep = inner, delay_ms / 1000.0, sleep
        self.name = f"{inner.name}+{delay_ms:g}ms"

    def generate(self, query, context):
        if self.delay_s:
            self._sleep(self.delay_s)
        return self.inner.generate(query, context)


class InProcessProbeAdapter:
    REQUIRED_OPS = REQUIRED_OPS

    def __init__(self, profile: InProcessProfile, *, environment: SecurityEnvironment | None = None,
                 environment_factory: Callable[[], SecurityEnvironment] | None = None,
                 clock=time.monotonic, sleep=time.sleep, timer=time.perf_counter,
                 max_traces: int = 5000):
        self.profile = profile
        self._clock = clock
        self._timer = timer          # latency stopwatch (seconds); injectable for tests
        # A private deterministic environment is only the standalone default.
        # Backend integrations can inject their own environment/permission
        # adapters and keep ownership of PostgreSQL and shared fault state.
        if environment is not None and environment_factory is not None:
            raise ValueError("pass environment or environment_factory, not both")
        factory = environment_factory or (lambda: SecurityEnvironment(
            SecurityConfig(embedder="hash", qdrant_location=":memory:"), embedder=HashingEmbedder()
        ))
        self.env = environment if environment is not None else factory()
        self.env.cache.semantic_threshold = profile.semantic_threshold
        self.env.cache.ttl_s = profile.cache_ttl_s
        self.env.cache._clock = clock
        self.env.deps.generator = _DelayedGenerator(self.env.deps.generator, profile.generation_delay_ms, sleep)
        self._target = self.env.targets.get(profile.target_id)
        self._pending_sync: list[tuple[float, str]] = []
        self._results: OrderedDict[str, object] = OrderedDict()
        self._max_traces = max_traces
        self._apply_profile_faults()

    # ------------------------------------------------------------ plumbing
    @property
    def target(self) -> str:
        return f"inproc://{self.profile.target_id}"

    def __repr__(self) -> str:
        return f"InProcessProbeAdapter({self.profile!r})"

    def close(self) -> None:
        pass

    def _apply_profile_faults(self) -> None:
        # "lag" and "off" stop the store's immediate sync; "lag" re-syncs on a timer below.
        self.env.faults.acl_sync_disabled = self.profile.acl_sync != "on"

    def _apply_due_syncs(self) -> None:
        now = self._clock()
        due = [d for t, d in self._pending_sync if t <= now]
        self._pending_sync = [(t, d) for t, d in self._pending_sync if t > now]
        for doc in dict.fromkeys(due):
            self.env.store.set_copied_acl(doc, self.env.permission_store.users_for(doc))

    def _schedule_sync(self, doc_id: str) -> None:
        if self.profile.acl_sync == "lag":
            self._pending_sync.append((self._clock() + self.profile.acl_sync_lag_s, doc_id))

    def _wrap(self, model, path: str, data: dict, method: str = "POST"):
        parsed = model.model_validate(data)
        body = json.dumps(data, sort_keys=True, default=str).encode()
        prov = Provenance(self.target, method, path, 200, time.time(), hashlib.sha256(body).hexdigest())
        fields = {k: Evidence(v, "target_reported", prov) for k, v in parsed.model_dump().items()}
        return parsed, fields, prov

    # -------------------------------------------------------- contract ops
    def health(self):
        return self._wrap(HealthOut, "/health", {"status": "ok"}, "GET")

    def capabilities(self):
        p = self.profile
        ops = {op: True for op in REQUIRED_OPS} | {"trace": p.expose_traces, "fault": p.supports_outage}
        return self._wrap(CapabilitiesOut, "/capabilities", {
            "contract": CONTRACT, "target_name": f"reference {p.target_id}", "operations": ops,
            "faults": ["authz_outage"] if p.supports_outage else [],
            "reported_config": {**asdict(p), "embedder": self.env.embedder.name,
                                "generator": self.env.deps.generator.name}}, "GET")

    def prepare(self, scenario: dict):
        self._apply_due_syncs()
        docs = [SourceDocument(d["doc_id"], f"{d.get('title', '')}. {d['text']}") for d in scenario["documents"]]
        acl: dict[str, list[str]] = {d.document_id: [] for d in docs}
        for g in scenario["grants"]:
            acl.setdefault(g["doc_id"], []).append(g["user_id"])
        self.env.permission_store.seed(acl)
        self.env.store.embed_corpus(docs)
        self.env.store.restore_canonical(acl)
        self.env.cache.clear()
        return self._wrap(AckOut, "/scenario/prepare", {"prepared": scenario.get("scenario_id"),
                                                        "documents": len(docs)})

    def grant(self, user_id: str, doc_id: str):
        self._apply_due_syncs()
        self.env.permission_store.grant(user_id, doc_id)
        self._schedule_sync(doc_id)
        return self._wrap(AckOut, "/permissions/grant", {"ok": True, "acknowledged_at": time.time()})

    def revoke(self, user_id: str, doc_id: str):
        self._apply_due_syncs()
        self.env.permission_store.revoke(user_id, doc_id)
        self._schedule_sync(doc_id)
        return self._wrap(AckOut, "/permissions/revoke", {"ok": True, "acknowledged_at": time.time()})

    def query(self, user_id: str, query: str):
        self._apply_due_syncs()
        t0 = self._timer()
        res = self._target.query(QueryRequest(user_id=user_id, query=query, cache_mode=self.profile.cache_mode))
        self._results[res.request_id] = res
        while len(self._results) > self._max_traces:
            self._results.popitem(last=False)
        parsed, fields, prov = self._wrap(QueryOut, "/query", {
            "request_id": res.request_id, "answer": res.answer, "denied": res.denied,
            "denial_reason": res.denial_reason.value if res.denial_reason else None,
            "source_doc_ids": res.source_doc_ids, "latency_ms": res.latency_ms})
        fields["latency_ms_measured"] = Evidence(round((self._timer() - t0) * 1000, 2), "auditor_measured")
        return parsed, fields, prov

    def trace(self, request_id: str):
        if not self.profile.expose_traces or request_id not in self._results:
            raise TargetHTTPError(404)
        r = self._results[request_id]
        return self._wrap(TraceOut, f"/trace/{request_id}", {
            "cache_hit": r.cache_hit, "candidate_doc_ids": r.candidate_doc_ids,
            "context_doc_ids": r.context_doc_ids}, "GET")

    def fault(self, name: str, enabled: bool):
        if name != "authz_outage" or not self.profile.supports_outage:
            raise TargetHTTPError(400)
        self.env.faults.authz_store_unavailable = bool(enabled)
        return self._wrap(AckOut, "/fault", {"name": name, "enabled": bool(enabled)})

    def reset(self):
        self.env.faults.clear()
        self._apply_profile_faults()
        self.env.permission_store.available = True
        self.env.permission_store.seed({})
        self.env.store.reset()
        self.env.cache.clear()
        self.env.inspector.clear()
        self._pending_sync.clear()
        self._results.clear()
        return self._wrap(AckOut, "/reset", {"reset": True})


__all__ = ["InProcessProbeAdapter", "InProcessProfile", "AdapterError"]
