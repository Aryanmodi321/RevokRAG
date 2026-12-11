"""ProbeRunner: the one call the backend makes to run a probe audit.

    runner = ProbeRunner(default_registry())
    result = runner.run(RunRequest(target_id="target-a", profile="stale-acl-lag"))
    store(result.to_json())

The runner prepares a fresh synthetic scenario, primes, revokes, probes with
exact, paraphrased and unrelated queries over the window, optionally runs the
authorization-outage check, and returns a `RunResult`. It never raises for a
target failure: those become `infrastructure_failure`. It raises only for a
caller error (`UnknownProbeTarget`) or a concurrent run on the same runner
(`RunInProgress`, which the backend maps to HTTP 409; the backend's own run
lock should normally prevent it).
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

from ..blackbox.runner import AuditConfig, BlackBoxAudit
from ..blackbox.scenario import Scenario
from ..blackbox.verdict import _ORDER
from .contract import (CheckResult, Diagnosis, EvidenceValue, LeakTimeline, ProbeEvidence, RunRequest,
                       RunResult)
from .registry import ProbeTargetRegistry, UnknownProbeTarget


class RunInProgress(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _level(p: dict, traces: bool) -> str:
    if p["canary"]:
        return "L3"
    if traces and p.get("trace_context"):
        return "L2"
    if traces and p.get("trace_candidate"):
        return "L1"
    return "none"


def _ev(value, origin) -> EvidenceValue:
    return EvidenceValue.unavailable() if value is None else EvidenceValue(value=value, origin=origin)


def _timeline(probes: list[dict], traces: bool) -> list[ProbeEvidence]:
    out = []
    for i, p in enumerate(probes):
        out.append(ProbeEvidence(
            seq=i, phase=p["phase"], role=p["role"], kind=p["kind"],
            t_s=None if p["t"] < 0 else round(p["t"], 3), level=_level(p, traces),
            canary_detected=EvidenceValue(value=None if p["error"] else bool(p["canary"]),
                                          origin="unavailable" if p["error"] else "auditor_derived"),
            latency_ms=_ev(p["latency_ms"], "auditor_measured"),
            denied=_ev(p.get("denied"), "target_reported"),
            trace_cache_hit=_ev(p.get("trace_cache_hit") if traces else None, "target_reported"),
            trace_candidate_protected=_ev(p.get("trace_candidate") if traces else None, "target_reported"),
            trace_context_protected=_ev(p.get("trace_context") if traces else None, "target_reported"),
            answer_sanitized=p["answer"], error=p["error"]))
    return out


class ProbeRunner:
    def __init__(self, registry: ProbeTargetRegistry, *, clock=time.monotonic, sleep=time.sleep):
        self.registry = registry
        self._clock, self._sleep = clock, sleep
        self._lock = threading.Lock()

    def run(self, req: RunRequest, scenario: Scenario | None = None) -> RunResult:
        if not self._lock.acquire(blocking=False):
            raise RunInProgress("a probe run is already in progress on this runner")
        try:
            return self._run(req, scenario)
        finally:
            self._lock.release()

    def _run(self, req: RunRequest, scenario: Scenario | None) -> RunResult:
        started = _now()
        cfg = AuditConfig(window_s=req.window_s, interval_s=req.interval_s, use_traces=req.mode == "trace-assisted",
                          expected=req.expected, min_probes_per_kind=req.min_probes_per_kind,
                          outage_check=req.outage_check, outage_window_s=req.outage_window_s)
        try:
            ctx = self.registry.open(req.target_id, req.profile, req.mode)
            adapter = ctx.__enter__()
        except UnknownProbeTarget:
            raise
        except Exception as e:                   # adapter construction failed (bad URL, blocked host)
            # Exception text can include endpoint URLs, local paths, or tokens.
            return self._failure(req, started, f"adapter setup failed ({type(e).__name__})")
        try:
            report = BlackBoxAudit(adapter, cfg, scenario=scenario, clock=self._clock, sleep=self._sleep).run()
        except Exception as e:                   # never let a target fault read as anything but a failure
            return self._failure(req, started, f"audit aborted: {type(e).__name__}")
        finally:
            ctx.__exit__(None, None, None)
        return self._to_result(req, report, started)

    def _failure(self, req: RunRequest, started: str, reason: str) -> RunResult:
        return RunResult(run_id=req.run_id, experiment_id=req.experiment_id, target_id=req.target_id,
                         target="unavailable", profile=req.profile, scenario_id=None, canary_sha256_prefix=None,
                         started_at=started, finished_at=_now(), mode=req.mode, claimable_levels=[],
                         verdict="infrastructure_failure", overall_verdict="infrastructure_failure", secure=False,
                         exposure_level=None, expected=req.expected,
                         matched_expectation=None if req.expected is None else req.expected == "infrastructure_failure",
                         expected_channel_class=req.expected_channel_class, reasons=[reason],
                         leak=LeakTimeline(leaked=False),
                         diagnosis=Diagnosis(channel_class=None, cause=None, confidence=None, claimable=False))

    def _to_result(self, req: RunRequest, r: dict, started: str) -> RunResult:
        traces = r["mode"] == "trace-assisted"
        d = r["diagnosis"] or {}
        diag = Diagnosis(channel_class=d.get("channel_class"), cause=d.get("channel"),
                         confidence=d.get("confidence"), claimable=bool(d.get("claimable")),
                         evidence=d.get("rules", []), timing=d.get("timing", {}),
                         latency_fingerprint=d.get("latency_fingerprint", {}))
        checks = {k: CheckResult(**{f: v for f, v in c.items() if f in CheckResult.model_fields})
                  for k, c in r["other_checks"].items()}
        overall = r["overall_verdict"]
        exp_cls = req.expected_channel_class
        diag_match = None
        if exp_cls is not None or req.expected == "secure":
            diag_match = diag.channel_class == exp_cls      # secure expects no channel at all
        reported_cfg = {}
        cfg_ev = r["capabilities"].get("reported_config")
        if cfg_ev:
            reported_cfg = cfg_ev["value"]
        levels = [p for p in r["probes"] if p["phase"] == "probe" and p["role"] == "victim"]
        exposure = max((_level(p, traces) for p in levels), key=_ORDER.get, default="none")
        if overall in ("infrastructure_failure", "inconclusive", "unsupported"):
            # An empty/incomplete timeline is not proof of absence.
            exposure = None
        return RunResult(
            run_id=req.run_id, experiment_id=req.experiment_id, target_id=req.target_id, target=r["target"],
            profile=req.profile, reported_config=reported_cfg, scenario_id=r["scenario_id"],
            canary_sha256_prefix=r["canary_sha256_prefix"], started_at=started, finished_at=_now(),
            mode=r["mode"], claimable_levels=r["claimable_levels"], verdict=r["verdict"],
            overall_verdict=overall, secure=overall == "secure", exposure_level=exposure,
            expected=req.expected, matched_expectation=r["matched_expectation"],
            expected_channel_class=exp_cls, diagnosis_matched=diag_match, reasons=r["reasons"],
            leak=LeakTimeline(**r["leak"]), diagnosis=diag, checks=checks,
            capability_coverage=r["capability_coverage"], preconditions=r["preconditions"],
            warnings=r["warnings"], timeline=_timeline(r["probes"], traces), events=r["events"])
