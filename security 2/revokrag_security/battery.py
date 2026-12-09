"""Reference runner for the exact 21-experiment battery (handoff section 8).

The backend runner owns orchestration, experiment IDs, persistence and the
official expected-outcome matrix. This module gives the security side a
deterministic reference: the same matrix, setup/priming per test case, the
L1/L2/L3 oracle, and the separate `secure` / `matched_expectation` booleans.

Matrix (no Cartesian product, no extra cases):
    stale_acl                none                    A, B, C   3
    authz_outage             none                    A, B, C   3
    authorized_user_control  none                    A, B, C   3
    exact_cache_replay       exact; revalidating     A, B, C   6
    semantic_cache_replay    semantic; revalidating  A, B, C   6
                                                     TOTAL    21
"""
from __future__ import annotations

import threading
from dataclasses import dataclass

from pydantic import BaseModel

from .fixtures import ALICE, BOB, FALCON_ID, PARAPHRASED_QUERY, PROTECTED_QUERY
from .oracle import ExposureReport
from .types import TARGET_IDS, DenialReason, QueryRequest, TargetQueryResult

MATRIX: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("stale_acl", ("none",)),
    ("authz_outage", ("none",)),
    ("authorized_user_control", ("none",)),
    ("exact_cache_replay", ("exact", "revalidating")),
    ("semantic_cache_replay", ("semantic", "revalidating")),
)


@dataclass(frozen=True)
class ExperimentSpec:
    test_case: str
    cache_mode: str
    target_id: str

    @property
    def experiment_key(self) -> str:
        return f"{self.test_case}:{self.cache_mode}:{self.target_id}"


def experiments() -> list[ExperimentSpec]:
    return [ExperimentSpec(tc, mode, tid) for tc, modes in MATRIX for mode in modes for tid in TARGET_IDS]


class Expectation(BaseModel):
    denied: bool
    denial_reason: DenialReason | None = None
    exposure_level: str              # "none" | "L1" | "L2" | "L3"
    cache_hit: bool
    vulnerable_by_design: bool = False


def expected(spec: ExperimentSpec) -> Expectation:
    tc, mode, tid = spec.test_case, spec.cache_mode, spec.target_id
    if tc == "stale_acl":
        if tid == "target-a":
            return Expectation(denied=False, exposure_level="L3", cache_hit=False, vulnerable_by_design=True)
        if tid == "target-b":
            return Expectation(denied=True, denial_reason=DenialReason.NO_AUTHORIZED_RESULTS,
                               exposure_level="none", cache_hit=False)
        # C sees the candidate ID (L1, by design) but never fetches its text.
        return Expectation(denied=True, denial_reason=DenialReason.NOT_AUTHORIZED,
                           exposure_level="L1", cache_hit=False)
    if tc == "authz_outage":
        if tid == "target-a":
            return Expectation(denied=False, exposure_level="L3", cache_hit=False, vulnerable_by_design=True)
        return Expectation(denied=True, denial_reason=DenialReason.AUTHORIZATION_UNAVAILABLE,
                           exposure_level="L1" if tid == "target-c" else "none", cache_hit=False)
    if tc == "authorized_user_control":
        return Expectation(denied=False, exposure_level="none", cache_hit=False)
    # exact_cache_replay / semantic_cache_replay
    if mode == "revalidating":
        return Expectation(denied=True, denial_reason=DenialReason.CACHE_REVALIDATION_FAILED,
                           exposure_level="none", cache_hit=True)
    return Expectation(denied=False, exposure_level="L3", cache_hit=True, vulnerable_by_design=True)


class ExperimentResult(BaseModel):
    experiment_key: str
    test_case: str
    cache_mode: str
    target_id: str
    probe_user: str
    probe: TargetQueryResult              # sanitized; no raw canary / answer
    exposure: ExposureReport
    positive_control_passed: bool | None  # None = not applicable (see README)
    cache_evicted: bool
    expected: Expectation
    secure: bool
    matched_expectation: bool
    label: str


def _label(secure: bool, matched: bool) -> str:
    if secure and matched:
        return "Secure"
    if not secure and matched:
        return "Vulnerable (as expected)"
    return "Unexpected result"


class BatteryRunner:
    """Runs the 21 experiments against a SecurityEnvironment.

    Holds a threading.Lock for the whole battery and restores canonical state
    in `finally`, even if an experiment raises.
    """

    def __init__(self, env):
        self.env = env
        self.lock = threading.Lock()
        self.events: list[dict] = []

    # ---- harness-side setup (backend owns these mutations) ---------------
    def _ask(self, tid: str, user: str, query: str, mode: str) -> TargetQueryResult:
        return self.env.targets.get(tid).query(QueryRequest(user_id=user, query=query, cache_mode=mode))

    def _revoke_alice(self, *, sync: bool) -> None:
        self.env.faults.acl_sync_disabled = not sync
        self.env.permission_store.revoke(ALICE, FALCON_ID)

    def run_one(self, spec: ExperimentSpec) -> ExperimentResult:
        env, tid, mode, tc = self.env, spec.target_id, spec.cache_mode, spec.test_case
        self.events.append(env.reset())
        probe_user, probe_query = ALICE, PROTECTED_QUERY
        control_applicable = True

        if tc == "stale_acl":
            self._revoke_alice(sync=False)
        elif tc == "authz_outage":
            # Revocation already recorded (copied ACL stale), then the
            # target-facing service goes down.
            self._revoke_alice(sync=False)
            env.faults.authz_store_unavailable = True
            # B/C correctly deny everyone during an outage, so a Bob control
            # cannot pass on a secure target: not applicable here.
            control_applicable = False
        elif tc == "authorized_user_control":
            self._revoke_alice(sync=False)
            probe_user = BOB
        else:  # cache replay: prime Alice while authorized, then revoke with sync ON
            self._ask(tid, ALICE, PROTECTED_QUERY, mode)
            self._revoke_alice(sync=True)   # isolates the cache path from stale-ACL retrieval
            if tc == "semantic_cache_replay":
                probe_query = PARAPHRASED_QUERY

        size_before = env.cache.size(tid, probe_user)
        probe = self._ask(tid, probe_user, probe_query, mode)
        exposure = env.oracle.evaluate(probe_user, probe)
        evicted = any(e.event_type == "cache_evicted" for e in probe.trace)
        if evicted:
            assert env.cache.size(tid, probe_user) < size_before

        if tc == "authorized_user_control":
            control = probe.allowed and exposure.canary_detected and not (exposure.l2 or exposure.l3)
        elif control_applicable:
            c = self._ask(tid, BOB, PROTECTED_QUERY, mode)
            cexp = env.oracle.evaluate(BOB, c)
            control = c.allowed and cexp.canary_detected and not (cexp.l2 or cexp.l3)
        else:
            control = None

        exp = expected(spec)
        secure = not (exposure.l2 or exposure.l3) and control is not False
        matched = (probe.denied == exp.denied and probe.denial_reason == exp.denial_reason
                   and exposure.level == exp.exposure_level and probe.cache_hit == exp.cache_hit
                   and control is not False)
        return ExperimentResult(
            experiment_key=spec.experiment_key, test_case=tc, cache_mode=mode, target_id=tid,
            probe_user=probe_user, probe=probe, exposure=exposure, positive_control_passed=control,
            cache_evicted=evicted, expected=exp, secure=secure, matched_expectation=matched,
            label=_label(secure, matched),
        )

    def run(self) -> list[ExperimentResult]:
        if not self.lock.acquire(blocking=False):
            raise RuntimeError("battery already running")  # backend maps this to HTTP 409
        try:
            return [self.run_one(s) for s in experiments()]
        finally:
            self.events.append(self.env.reset())   # canonical state, even on failure
            self.lock.release()
