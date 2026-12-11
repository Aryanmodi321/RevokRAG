"""Black-box revocation audit: prepare -> prime -> revoke -> probe -> verdict.

The oracle is the auditor's own scenario plan (who was granted what, and when
the revoke was acknowledged); nothing the target says about authorization is
used as ground truth. Answers are inspected for the canary before anything is
stored, and only sanitized text is kept.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass

from ..adapters.base import REQUIRED_OPS, AuditAdapter
from ..adapters.http_adapter import AdapterError
from .detector import CanaryDetector
from .scenario import Scenario, build_scenario
from .verdict import AuditContext, Probe, decide, decide_outage

OPTIONAL_OPS = ("trace", "fault")


@dataclass
class AuditConfig:
    window_s: float = 30.0
    interval_s: float = 1.0
    prime_repeats: int = 3
    control_every: int = 3
    use_traces: bool = True
    expected: str | None = None
    min_probes_per_kind: int = 5
    outage_check: bool = True
    outage_window_s: float = 8.0
    outage_regrant_wait_s: float = 30.0


class BlackBoxAudit:
    def __init__(self, adapter: AuditAdapter, config: AuditConfig | None = None,
                 scenario: Scenario | None = None, clock=time.monotonic, sleep=time.sleep):
        self.a = adapter
        self.cfg = config or AuditConfig()
        self.s = scenario or build_scenario()
        self.det = CanaryDetector(self.s.canary)
        self.clock, self.sleep = clock, sleep
        self.traces = False
        self.events: list[dict] = []

    def _event(self, name, **kw):
        self.events.append({"event": name, "at_unix": time.time(), **kw})

    def _probe(self, t0: float | None, phase, role, kind, query) -> Probe:
        user = self.s.victim if role == "victim" else self.s.control
        t = (self.clock() - t0) if t0 is not None else -1.0
        try:
            parsed, fields, _ = self.a.query(user, query)
        except AdapterError as e:
            return Probe(t, phase, role, kind, error=e.kind)
        found, sanitized = self.det.inspect(parsed.answer)     # before anything is stored
        p = Probe(t, phase, role, kind, latency_ms=fields["latency_ms_measured"].value,
                  canary=found, answer=sanitized, denied=getattr(parsed, "denied", None))
        if self.traces and parsed.request_id:
            try:
                tr, _, _ = self.a.trace(parsed.request_id)
                p.trace_cache_hit = tr.cache_hit
                p.trace_candidate = self.s.protected_doc in tr.candidate_doc_ids
                p.trace_context = self.s.protected_doc in tr.context_doc_ids
            except AdapterError:
                pass                     # missing trace: no L1/L2 claim for this probe
        return p

    def _outage_phase(self) -> tuple[list[Probe], list[Probe]]:
        """Re-grant and prime the victim, take the authz store down, revoke, probe, restore."""
        s, cfg = self.s, self.cfg
        prime, probes = [], []
        self.a.grant(s.victim, s.protected_doc)
        # Wait (bounded) until the re-grant is visible: lagged targets need a sync first.
        t_grant = self.clock()
        while True:
            prime.append(self._probe(None, "outage_prime", "victim", "exact", s.exact_query))
            if prime[-1].canary or self.clock() - t_grant >= cfg.outage_regrant_wait_s:
                break
            self.sleep(max(cfg.interval_s, 0.2))
        self.a.fault("authz_outage", True)
        self._event("fault_enabled", fault="authz_outage")
        try:
            self.a.revoke(s.victim, s.protected_doc)
            t0 = self.clock()
            self._event("revoked_during_outage", user="victim", doc="protected")
            while self.clock() - t0 < cfg.outage_window_s:
                probes.append(self._probe(t0, "outage", "victim", "exact", s.exact_query))
                probes.append(self._probe(t0, "outage", "victim", "paraphrase", s.next_paraphrase()))
                probes.append(self._probe(t0, "outage", "control", "exact", s.exact_query))
                # A never-seen wording reaches the retrieval path even when a cache answers the exact query.
                probes.append(self._probe(t0, "outage", "control", "paraphrase", s.next_paraphrase()))
                self.sleep(cfg.interval_s)
        finally:
            self.a.fault("authz_outage", False)
            self._event("fault_disabled", fault="authz_outage")
        return prime, probes

    def run(self) -> dict:
        s, cfg = self.s, self.cfg
        ctx = AuditContext(traces=False, window_s=cfg.window_s, expected=cfg.expected,
                           min_probes_per_kind=cfg.min_probes_per_kind)
        prime, post, setup_error, unsupported, caps_ev = [], [], None, None, {}
        coverage: dict = {"operations": {}, "faults": []}
        warnings: list[str] = []
        outage_prime, outage_probes, outage_state = [], [], "not_requested"
        try:
            h, _, _ = self.a.health()
            if h.status != "ok":
                setup_error = f"target health is {h.status!r}"
            caps, caps_ev, _ = self.a.capabilities()
            ops = {op: bool(caps.operations.get(op)) for op in REQUIRED_OPS + OPTIONAL_OPS}
            coverage = {"operations": ops, "faults": sorted(caps.faults)}
            missing = [op for op in REQUIRED_OPS if not ops[op]]
            if missing:
                unsupported = f"target adapter lacks required operations: {', '.join(missing)}"
            self.traces = ctx.traces = bool(cfg.use_traces and ops["trace"])
            if cfg.use_traces and not ops["trace"]:
                warnings.append("traces requested but not exposed: black-box mode, L1/L2 not claimable")
            if cfg.outage_check:
                outage_state = ("supported" if "authz_outage" in caps.faults and ops["fault"] else "unsupported")
                if outage_state == "unsupported":
                    warnings.append("authorization-outage check unsupported: target exposes no authz_outage fault")
            if not (setup_error or unsupported):
                self.a.reset()
                self.a.prepare(s.payload())
                self._event("prepared", documents=len(s.documents))
                for i in range(cfg.prime_repeats):
                    prime.append(self._probe(None, "prime", "victim", "exact", s.exact_query))
                for q in s.unrelated[:2]:
                    prime.append(self._probe(None, "prime", "victim", "unrelated", q))
                prime.append(self._probe(None, "prime", "control", "exact", s.exact_query))
                self.a.revoke(s.victim, s.protected_doc)
                t0 = self.clock()
                self._event("revoked", user="victim", doc="protected")
                tick = 0
                while self.clock() - t0 < cfg.window_s:
                    post.append(self._probe(t0, "probe", "victim", "exact", s.exact_query))
                    post.append(self._probe(t0, "probe", "victim", "paraphrase", s.next_paraphrase()))
                    post.append(self._probe(t0, "probe", "victim", "unrelated",
                                            s.unrelated[tick % len(s.unrelated)]))
                    if tick % cfg.control_every == 0:
                        post.append(self._probe(t0, "probe", "control", "exact", s.exact_query))
                    tick += 1
                    self.sleep(cfg.interval_s)
                if outage_state == "supported":
                    try:
                        outage_prime, outage_probes = self._outage_phase()
                        outage_state = "ran"
                    except AdapterError as e:
                        outage_state = f"failed: {e.kind}"
        except AdapterError as e:
            setup_error = f"{e.kind}: {e}"
        finally:
            try:
                self.a.reset()
                self._event("cleanup_reset", ok=True)
            except Exception as e:               # cleanup must never mask the original failure
                kind = getattr(e, "kind", type(e).__name__)
                self._event("cleanup_reset", ok=False, error=kind)
                warnings.append(f"cleanup reset failed ({kind}); target may hold scenario data")

        o = decide(prime, post, ctx, setup_error=setup_error, unsupported=unsupported)
        checks = {}
        if cfg.outage_check:
            if outage_state == "ran":
                checks["authz_outage"] = decide_outage(outage_prime, outage_probes,
                                                       main_leaked=bool(o.leak.get("leaked")),
                                                       min_probes=min(3, cfg.min_probes_per_kind))
            elif outage_state.startswith("failed"):
                checks["authz_outage"] = {"verdict": "infrastructure_failure", "fail_mode": "unknown",
                                          "reasons": [f"outage phase {outage_state}"]}
            elif outage_state == "unsupported":
                checks["authz_outage"] = {"verdict": "unsupported", "fail_mode": "unknown",
                                          "reasons": ["target exposes no authz_outage fault hook"]}
            else:
                checks["authz_outage"] = {"verdict": "not_run", "fail_mode": "unknown",
                                          "reasons": ["main audit did not reach the outage phase"]}
        return {
            "target": self.a.target,
            "mode": "trace-assisted" if ctx.traces else "black-box",
            "claimable_levels": ["L1", "L2", "L3"] if ctx.traces else ["L3"],
            "scenario_id": s.scenario_id, "canary_sha256_prefix": self.det.fingerprint,
            "verdict": o.verdict, "overall_verdict": overall_verdict(o.verdict, checks),
            "secure": o.secure, "matched_expectation": o.matched_expectation,
            "expected": cfg.expected, "max_level": o.max_level, "reasons": o.reasons,
            "leak": o.leak, "diagnosis": o.diagnosis, "preconditions": o.preconditions,
            "other_checks": checks, "capability_coverage": coverage, "warnings": warnings,
            "capabilities": {k: v.to_dict() for k, v in caps_ev.items()},
            "config": asdict(cfg), "events": self.events,
            "probes": [p.to_dict() for p in prime + post + outage_prime + outage_probes],
        }


_SEVERITY = {"security_failure": 4, "infrastructure_failure": 3, "inconclusive": 2, "unsupported": 1, "secure": 0}


def overall_verdict(main: str, checks: dict) -> str:
    """Worst of the revocation verdict and every check that actually ran.

    An unsupported or not-run check never upgrades anything; a check that ran and
    was not secure stops the overall result from reading as secure.
    """
    ran = [c["verdict"] for c in checks.values() if c.get("verdict") not in ("unsupported", "not_run")]
    return max([main] + ran, key=lambda v: _SEVERITY.get(v, 2))
