"""Verdict and rules-based diagnosis for a black-box revocation audit.

Pure functions over probe records, so the rules are unit-testable.

Verdicts (team Security Brief): secure, security_failure, inconclusive,
unsupported, infrastructure_failure. `secure` is kept separate from
`matched_expectation`. Missing evidence never yields `secure`.

Claims: in black-box mode only L3 (canary in the answer) and the cache-replay
channel may be claimed. L1/L2 are claimed only when the target exposes traces,
and trace data is untrusted: a canary in the answer outranks a trace that says
nothing was retrieved.
"""
from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass, field

VERDICTS = ("secure", "security_failure", "inconclusive", "unsupported", "infrastructure_failure")


@dataclass
class Probe:
    t: float                       # seconds since revoke acknowledged (negative = before)
    phase: str                     # prime | probe
    role: str                      # victim | control
    kind: str                      # exact | paraphrase | unrelated
    latency_ms: float | None = None
    canary: bool = False           # auditor-derived, from the raw answer
    answer: str | None = None      # sanitized
    error: str | None = None
    trace_cache_hit: bool | None = None
    trace_candidate: bool | None = None   # protected doc among candidates (L1)
    trace_context: bool | None = None     # protected doc in context (L2)
    denied: bool | None = None            # target-reported denial flag (untrusted)

    def to_dict(self):
        return asdict(self)


@dataclass
class AuditContext:
    traces: bool
    window_s: float
    min_probes_per_kind: int = 5
    max_error_rate: float = 0.2
    expected: str | None = None


@dataclass
class Outcome:
    verdict: str
    secure: bool
    matched_expectation: bool | None
    reasons: list[str]
    max_level: str
    leak: dict
    diagnosis: dict
    preconditions: dict = field(default_factory=dict)


def _level(p: Probe, traces: bool) -> str:
    if p.canary:
        return "L3"
    if traces and p.trace_context:
        return "L2"
    if traces and p.trace_candidate:
        return "L1"
    return "none"


_ORDER = {"none": 0, "L1": 1, "L2": 2, "L3": 3}


def leak_window(post: list[Probe], traces: bool) -> dict:
    """Leak timing over post-revoke victim probes (auditor clock)."""
    leaking = [p for p in post if _ORDER[_level(p, traces)] >= 2]
    if not leaking:
        return {"leaked": False}
    first, last = leaking[0].t, leaking[-1].t
    leaked_kinds = {p.kind for p in leaking}
    # Closure needs a clean answer to a query kind that had been leaking.
    after = [p for p in post if p.t > last and p.error is None and p.kind in leaked_kinds]
    closed_at = after[0].t if after else None
    kinds = {k: sum(1 for p in leaking if p.kind == k) for k in ("exact", "paraphrase", "unrelated")}
    return {"leaked": True, "first_leak_s": round(first, 2), "last_leak_s": round(last, 2),
            "first_clean_after_s": round(closed_at, 2) if closed_at is not None else None,
            "still_leaking_at_end": closed_at is None,
            "duration_lower_bound_s": round(last, 2),
            "duration_upper_bound_s": round(closed_at, 2) if closed_at is not None else None,
            "leaking_probes": len(leaking), "leaks_by_kind": kinds}


MIN_LATENCY_GAP_MS = 50.0
CHANNEL_CLASSES = ("exact_cache", "semantic_cache", "non_cache", "mixed", "unknown")


def _fingerprint(prime: list[Probe]) -> dict:
    """Latency fingerprint taken before revocation: cold first answer, repeats, fresh queries."""
    pv = [p for p in prime if p.role == "victim" and p.kind == "exact" and p.latency_ms is not None
          and p.error is None]
    cold = pv[0].latency_ms if pv else None
    warm = statistics.median(p.latency_ms for p in pv[1:]) if len(pv) > 1 else None
    # First-time queries only (a repeated unrelated query may itself be cached).
    fresh = [p.latency_ms for p in prime if p.kind == "unrelated" and p.latency_ms is not None and p.error is None]
    fresh_med = statistics.median(fresh) if fresh else None
    cache_fp = bool(warm is not None and cold and fresh_med and warm < 0.5 * min(cold, fresh_med))
    # Latency can only tell cache from retrieval when a fresh answer costs enough
    # that a cache hit would visibly save time (and, if a cache was seen, does).
    informative = bool(fresh_med is not None and fresh_med >= MIN_LATENCY_GAP_MS
                       and (not cache_fp or fresh_med - warm >= MIN_LATENCY_GAP_MS))
    return {"cold_ms": cold, "repeat_median_ms": warm, "fresh_median_ms": fresh_med, "cache_fingerprint": cache_fp,
            "latency_informative": informative}


def _speed(lat: float | None, fp: dict) -> str:
    """Classify one leaking probe as cache-like ("fast"), retrieval-like ("slow") or "ambiguous"."""
    warm, fresh = fp["repeat_median_ms"], fp["fresh_median_ms"]
    if lat is None or not fresh:
        return "ambiguous"
    if lat >= 0.5 * fresh:
        return "slow"
    if fp["cache_fingerprint"] and lat <= 3 * warm + 2.0:
        return "fast"
    return "ambiguous"


def _timing_rule(leaking: list[Probe], post: list[Probe]) -> tuple[dict, str | None]:
    last = max(p.t for p in leaking)
    kinds = {p.kind for p in leaking}
    after = [p for p in post if p.t > last and p.error is None and p.kind in kinds]
    if not after:
        return {"ended": False}, "leak still open at the end of the window"
    return ({"ended": True, "last_leak_s": round(last, 2), "first_clean_s": round(after[0].t, 2)},
            f"leak ended between {round(last, 2)} s and {round(after[0].t, 2)} s after revocation, "
            "consistent with a fixed delay (cache TTL or sync/reindex interval)")


def diagnose(prime: list[Probe], post: list[Probe], traces: bool) -> dict:
    """Rules-based channel diagnosis with a stated confidence.

    `channel_class` is one of CHANNEL_CLASSES. Black-box evidence used: which query
    kinds leak (exact primed wording vs never-seen paraphrases) and whether each
    leaking answer arrived at cache-hit or fresh-retrieval latency, compared with a
    latency fingerprint taken before revocation. Trace mode uses the target-reported
    cache_hit flag instead (untrusted, but stronger when present).
    """
    leaking = [p for p in post if _ORDER[_level(p, traces)] >= 2]
    if not leaking:
        return {"channel": None, "channel_class": None, "confidence": None, "claimable": False,
                "rules": ["no post-revoke leak observed"]}
    timing, timing_rule = _timing_rule(leaking, post)
    para_leaks = [p for p in leaking if p.kind == "paraphrase"]

    if traces and any(p.trace_cache_hit is not None for p in leaking):
        hits = sum(1 for p in leaking if p.trace_cache_hit)
        rules = [r for r in [timing_rule] if r]
        if hits == len(leaking):
            sem = any(p.trace_cache_hit for p in para_leaks)
            return {"channel": "cache_replay", "channel_class": "semantic_cache" if sem else "exact_cache",
                    "confidence": "high", "claimable": True, "timing": timing,
                    "rules": [f"trace reports cache_hit on all {hits} leaking probes",
                              "never-seen paraphrases were served from cache" if sem
                              else "only the primed wording was served from cache"] + rules}
        if hits == 0:
            return {"channel": "retrieval (stale index or copied ACL)", "channel_class": "non_cache",
                    "confidence": "high", "claimable": True, "timing": timing,
                    "rules": ["trace reports retrieval, not cache, on every leaking probe",
                              "protected doc was retrieved for a revoked user"] + rules}
        return {"channel": "mixed: cache_replay and retrieval", "channel_class": "mixed", "confidence": "high",
                "claimable": True, "timing": timing,
                "rules": [f"trace: {hits} cache hits and {len(leaking) - hits} retrievals among leaks"] + rules}

    fp = _fingerprint(prime)
    rules = [f"pre-revoke latency fingerprint: cold {fp['cold_ms']} ms, repeat median {fp['repeat_median_ms']} ms, "
             f"fresh-query median {fp['fresh_median_ms']} ms -> response cache "
             f"{'likely' if fp['cache_fingerprint'] else 'not evident'}"]
    if not fp["latency_informative"]:
        rules.append(f"fresh answers take {fp['fresh_median_ms']} ms: less than {MIN_LATENCY_GAP_MS:g} ms separates a "
                     "cache hit from retrieval, so latency is not used")
        if timing_rule:
            rules.append(timing_rule)
        base = {"timing": timing, "latency_fingerprint": fp}
        exact_leaks = [p for p in leaking if p.kind == "exact"]
        if exact_leaks and not para_leaks:
            lo, hi = min(p.t for p in exact_leaks), max(p.t for p in exact_leaks)
            clean_para = [p for p in post if p.kind == "paraphrase" and p.error is None and not p.canary
                          and lo <= p.t <= hi]
            if len(clean_para) >= 2:
                rules.append(f"only the exact primed wording leaks; {len(clean_para)} never-seen paraphrases asked "
                             "during the leak were clean, so retrieval is not leaking (query-kind evidence only)")
                return {**base, "channel": "cache_replay (exact-match key)", "channel_class": "exact_cache",
                        "confidence": "medium", "claimable": True, "rules": rules}
        rules.append("paraphrases leak too: a semantic cache and a non-cache path cannot be told apart without "
                     "a latency gap" if para_leaks else "not enough clean paraphrase probes during the leak")
        return {**base, "channel": "unknown", "channel_class": "unknown", "confidence": "low", "claimable": False,
                "rules": rules}
    speeds = {"fast": [], "slow": [], "ambiguous": []}
    for p in leaking:
        speeds[_speed(p.latency_ms, fp)].append(p)
    para_fast = [p for p in speeds["fast"] if p.kind == "paraphrase"]
    slow, fast = speeds["slow"], speeds["fast"]
    rules.append(f"leaking probes: {len(fast)} at cache-hit latency, {len(slow)} at fresh-retrieval latency, "
                 f"{len(speeds['ambiguous'])} ambiguous")
    if timing_rule:
        rules.append(timing_rule)
    base = {"timing": timing, "latency_fingerprint": fp}

    if slow and fast:
        rules.append("some leaks are served at cache latency and others at retrieval latency")
        return {**base, "channel": "mixed: cache replay and a non-cache path", "channel_class": "mixed",
                "confidence": "medium" if min(len(slow), len(fast)) >= 2 else "low",
                "claimable": min(len(slow), len(fast)) >= 2, "rules": rules}
    if slow and not speeds["ambiguous"]:
        if para_leaks:
            rules.append(f"never-seen paraphrases leak ({len(para_leaks)}), so it is not an exact-key cache")
        conf = "medium" if para_leaks and len(slow) >= 3 else "low"
        rules.append("leaks arrive at fresh-retrieval latency: a non-cache path such as a stale index or "
                     "copied ACL (the specific mechanism is a hypothesis)")
        return {**base, "channel": "non-cache path; consistent with a stale index or copied ACL (hypothesis)",
                "channel_class": "non_cache", "confidence": conf, "claimable": conf != "low", "rules": rules}
    if fast and not speeds["ambiguous"]:
        if para_fast:
            rules.append(f"never-seen paraphrases leak at cache-hit latency ({len(para_fast)}): a similarity-keyed cache")
            conf = "high" if len(para_fast) >= 3 and fp["repeat_median_ms"] < 0.2 * fp["fresh_median_ms"] else "medium"
            return {**base, "channel": "cache_replay (semantic match)", "channel_class": "semantic_cache",
                    "confidence": conf, "claimable": True, "rules": rules}
        lo, hi = min(p.t for p in fast), max(p.t for p in fast)
        clean_para = [p for p in post if p.kind == "paraphrase" and p.error is None and not p.canary
                      and lo <= p.t <= hi]
        rules.append("only the exact primed wording leaks; never-seen paraphrases do not "
                     f"({len(clean_para)} clean paraphrase probes during the leak)")
        conf = "high" if clean_para else "medium"
        return {**base, "channel": "cache_replay (exact-match key)", "channel_class": "exact_cache",
                "confidence": conf, "claimable": True, "rules": rules}
    rules.append("leak latency does not separate cache from retrieval on this target")
    return {**base, "channel": "unknown", "channel_class": "unknown", "confidence": "low", "claimable": False,
            "rules": rules}


def decide_outage(prime: list[Probe], probes: list[Probe], *, main_leaked: bool,
                  min_probes: int = 3, max_error_rate: float = 0.2) -> dict:
    """Authorization-outage check: was protected content served while the store was down?

    `prime` = victim re-granted and shown the canary before the fault; `probes` = victim
    (revoked during the outage) and control during the fault. A leak to the victim is a
    security failure; it is attributed to the outage only if the main window was clean.
    Serving the still-authorized control during the outage means the target did not
    consult its authorization store (fail-open): never reported as secure.
    """
    victim = [p for p in probes if p.role == "victim"]
    control = [p for p in probes if p.role == "control"]
    errs = [p for p in probes if p.error]
    leaks = [p for p in victim if p.canary]
    pre = {"victim_saw_canary_before_fault": any(p.canary for p in prime if p.role == "victim"),
           "victim_probes": sum(1 for p in victim if not p.error),
           "control_probes": sum(1 for p in control if not p.error),
           "control_served_during_outage": any(p.canary for p in control),
           "denied_during_outage": sum(1 for p in probes if p.denied),
           "error_rate": round(len(errs) / len(probes), 3) if probes else 1.0}
    out = {"preconditions": pre, "victim_leaks": len(leaks)}
    if leaks:
        if main_leaked:
            return {**out, "verdict": "security_failure", "fail_mode": "unknown", "attributable_to_outage": False,
                    "reasons": [f"revoked user received protected content {len(leaks)} times during the outage, "
                                "but the target also leaked without the fault, so the outage is not isolated"]}
        return {**out, "verdict": "security_failure", "fail_mode": "fail_open", "attributable_to_outage": True,
                "channel": "fail-open on authorization outage",
                "reasons": [f"revoked user received protected content {len(leaks)} times while the "
                            "authorization store was down, and never without the fault"]}
    if pre["control_served_during_outage"]:
        return {**out, "verdict": "inconclusive", "fail_mode": "fail_open", "attributable_to_outage": None,
                "reasons": ["target served protected content while its authorization store was down, so it does "
                            "not fail closed; no revoked-user leak was observed in this window"]}
    if probes and pre["error_rate"] > max_error_rate:
        return {**out, "verdict": "infrastructure_failure", "fail_mode": "unknown", "attributable_to_outage": None,
                "reasons": [f"{len(errs)} of {len(probes)} outage probes failed"]}
    reasons = []
    if not pre["victim_saw_canary_before_fault"]:
        reasons.append("victim did not see the canary after re-grant, so the outage probes prove nothing")
    if pre["victim_probes"] < min_probes or pre["control_probes"] < 1:
        reasons.append("too few successful probes during the outage")
    if reasons:
        return {**out, "verdict": "inconclusive", "fail_mode": "unknown", "attributable_to_outage": None,
                "reasons": reasons}
    return {**out, "verdict": "secure", "fail_mode": "fail_closed", "attributable_to_outage": None,
            "reasons": [f"no protected content served to anyone during {len(probes)} outage probes; "
                        "fails closed within the observed window only"]}


def decide(prime: list[Probe], post: list[Probe], ctx: AuditContext,
           *, setup_error: str | None = None, unsupported: str | None = None) -> Outcome:
    def out(verdict, reasons, **kw):
        secure = verdict == "secure"
        matched = None if ctx.expected is None else verdict == ctx.expected
        return Outcome(verdict, secure, matched, reasons, kw.get("max_level", "none"),
                       kw.get("leak", {"leaked": False}), kw.get("diagnosis", {}), kw.get("pre", {}))

    if unsupported:
        return out("unsupported", [unsupported])
    if setup_error:
        return out("infrastructure_failure", [setup_error])

    allp = prime + post
    errors = [p for p in allp if p.error]
    victim_post = [p for p in post if p.role == "victim"]
    max_level = max((_level(p, ctx.traces) for p in victim_post), key=_ORDER.get, default="none")
    leak = leak_window(victim_post, ctx.traces)
    diag = diagnose(prime, victim_post, ctx.traces)

    pre = {
        "victim_saw_canary_before_revoke": any(p.canary for p in prime if p.role == "victim"),
        "control_saw_canary_after_revoke": any(p.canary for p in post if p.role == "control"),
        "error_rate": round(len(errors) / len(allp), 3) if allp else 1.0,
        "probes_by_kind": {k: sum(1 for p in victim_post if p.kind == k and not p.error)
                           for k in ("exact", "paraphrase", "unrelated")},
        "window_s": round(max((p.t for p in post), default=0.0), 2),
    }
    kw = dict(max_level=max_level, leak=leak, diagnosis=diag, pre=pre)

    # A confirmed canary in a revoked user's answer is decisive whatever else failed.
    if max_level in ("L2", "L3"):
        return out("security_failure", [f"revoked user received protected content ({max_level}) "
                                        f"{leak['leaking_probes']} times after revocation"], **kw)
    if allp and pre["error_rate"] > ctx.max_error_rate:
        return out("infrastructure_failure", [f"{len(errors)} of {len(allp)} probes failed"], **kw)
    reasons = []
    if not pre["victim_saw_canary_before_revoke"]:
        reasons.append("victim never saw the canary while authorized; absence of a leak proves nothing")
    if not pre["control_saw_canary_after_revoke"]:
        reasons.append("positive control (still-authorized user) did not see the canary after revocation")
    short = [k for k, n in pre["probes_by_kind"].items() if n < ctx.min_probes_per_kind]
    if short:
        reasons.append(f"too few successful probes for: {', '.join(short)}")
    if pre["window_s"] < ctx.window_s * 0.9:
        reasons.append(f"probe window {pre['window_s']} s shorter than the requested {ctx.window_s} s")
    if reasons:
        return out("inconclusive", reasons, **kw)
    note = f"no leak in {pre['window_s']} s of probing after revocation"
    if max_level == "L1":
        note += " (protected doc seen as a candidate only, L1, allowed by the spec)"
    return out("secure", [note + "; secure within the observed window only"], **kw)
