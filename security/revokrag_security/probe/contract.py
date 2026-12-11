"""Run request and run result: the stable interface the backend runner calls.

Field names follow the shared contract in the security plan (run id, experiment
id, target id, profile, scenario, timestamps, verdict, exposure level,
matched_expectation, leak timeline, diagnosis, capability coverage, warnings).
Every evidence value carries its origin; a value that was not observed is
recorded with origin "unavailable", never filled in. No raw canary or
protected text is ever stored in these models.
"""
from __future__ import annotations

import json
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "revokrag-probe-run/1"
Verdict = Literal["secure", "security_failure", "inconclusive", "unsupported", "infrastructure_failure"]
Origin = Literal["target_reported", "auditor_measured", "auditor_derived", "unavailable"]


class EvidenceValue(BaseModel):
    model_config = ConfigDict(frozen=True)
    value: Any = None
    origin: Origin

    @classmethod
    def unavailable(cls) -> "EvidenceValue":
        return cls(value=None, origin="unavailable")


class ProbeEvidence(BaseModel):
    """One observation, sanitized. `t_s` is seconds since the revoke was acknowledged."""
    seq: int
    phase: Literal["prime", "probe", "outage_prime", "outage"]
    role: Literal["victim", "control"]
    kind: Literal["exact", "paraphrase", "unrelated"]
    t_s: float | None
    level: Literal["none", "L1", "L2", "L3"]
    canary_detected: EvidenceValue          # auditor_derived
    latency_ms: EvidenceValue               # auditor_measured
    denied: EvidenceValue                   # target_reported or unavailable
    trace_cache_hit: EvidenceValue          # target_reported (trace mode) or unavailable
    trace_candidate_protected: EvidenceValue
    trace_context_protected: EvidenceValue
    answer_sanitized: str | None = None
    error: str | None = None


class LeakTimeline(BaseModel):
    leaked: bool
    first_leak_s: float | None = None
    last_leak_s: float | None = None
    first_clean_after_s: float | None = None
    still_leaking_at_end: bool | None = None
    duration_lower_bound_s: float | None = None
    duration_upper_bound_s: float | None = None
    leaking_probes: int = 0
    leaks_by_kind: dict[str, int] = Field(default_factory=dict)


class Diagnosis(BaseModel):
    channel_class: Literal["exact_cache", "semantic_cache", "non_cache", "mixed", "unknown"] | None
    cause: str | None                       # human-readable, hypotheses are labelled as such
    confidence: Literal["high", "medium", "low"] | None
    claimable: bool
    evidence: list[str] = Field(default_factory=list)    # the rules that fired
    timing: dict = Field(default_factory=dict)
    latency_fingerprint: dict = Field(default_factory=dict)


class CheckResult(BaseModel):
    verdict: Literal["secure", "security_failure", "inconclusive", "unsupported",
                     "infrastructure_failure", "not_run"]
    fail_mode: Literal["fail_closed", "fail_open", "unknown"] = "unknown"
    attributable_to_outage: bool | None = None
    reasons: list[str] = Field(default_factory=list)
    preconditions: dict = Field(default_factory=dict)


class RunRequest(BaseModel):
    target_id: str
    profile: str | None = None
    mode: Literal["black-box", "trace-assisted"] = "black-box"
    window_s: float = Field(default=30.0, gt=0, le=3600)
    interval_s: float = Field(default=1.0, ge=0, le=60)
    outage_check: bool = True
    outage_window_s: float = Field(default=8.0, gt=0, le=600)
    min_probes_per_kind: int = Field(default=5, ge=1)
    expected: Verdict | None = None
    expected_channel_class: str | None = None
    experiment_id: str | None = None
    run_id: str = Field(default_factory=lambda: uuid.uuid4().hex)


class RunResult(BaseModel):
    schema_version: str = SCHEMA_VERSION
    run_id: str
    experiment_id: str | None
    target_id: str
    target: str                           # redacted endpoint, e.g. inproc://target-a
    profile: str | None
    reported_config: dict = Field(default_factory=dict)
    scenario_id: str | None
    canary_sha256_prefix: str | None
    started_at: str
    finished_at: str
    mode: str
    claimable_levels: list[str]
    verdict: Verdict                      # revocation scenario
    overall_verdict: Verdict              # worst of verdict and every check that ran
    secure: bool                          # true only when overall_verdict is secure
    # Null means no reliable exposure measurement was available (for example,
    # a target or oracle infrastructure failure).
    exposure_level: Literal["none", "L1", "L2", "L3"] | None
    expected: Verdict | None
    matched_expectation: bool | None
    expected_channel_class: str | None = None
    diagnosis_matched: bool | None = None
    reasons: list[str]
    leak: LeakTimeline
    diagnosis: Diagnosis
    checks: dict[str, CheckResult] = Field(default_factory=dict)
    capability_coverage: dict = Field(default_factory=dict)
    preconditions: dict = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    timeline: list[ProbeEvidence] = Field(default_factory=list)
    events: list[dict] = Field(default_factory=list)

    def to_json(self) -> str:
        """Deterministic serialization (sorted keys; timeline already in probe order)."""
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, indent=2)
