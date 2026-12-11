"""Verdict rules, diagnosis and canary hygiene of the black-box audit (offline)."""
import json
from pathlib import Path

import pytest

from revokrag_security.adapters.http_adapter import CapabilitiesOut, HealthOut, QueryOut, TraceOut, TargetTimeout
from revokrag_security.adapters.provenance import Evidence
from revokrag_security.blackbox import AuditConfig, BlackBoxAudit, CanaryDetector, Probe, build_scenario, decide
from revokrag_security.blackbox.verdict import AuditContext, diagnose, leak_window


def P(t, kind="exact", role="victim", canary=False, phase="probe", lat=500.0, **kw):
    return Probe(t, phase, role, kind, latency_ms=lat, canary=canary, **kw)


def good_prime():
    return [P(-1, phase="prime", canary=True, lat=800), P(-1, phase="prime", canary=True, lat=700),
            P(-1, phase="prime", canary=True, lat=750), P(-1, "unrelated", phase="prime", lat=700),
            P(-1, "unrelated", phase="prime", lat=720), P(-1, role="control", phase="prime", canary=True)]


def clean_post(n=10, window=10):
    out = []
    for i in range(n):
        t = i * window / (n - 1)
        out += [P(t), P(t, "paraphrase"), P(t, "unrelated")]
        if i % 3 == 0:
            out.append(P(t, role="control", canary=True))
    return out


CTX = AuditContext(traces=False, window_s=10)


def test_clean_run_is_secure_and_matched_is_separate():
    o = decide(good_prime(), clean_post(), AuditContext(traces=False, window_s=10, expected="security_failure"))
    assert o.verdict == "secure" and o.secure is True and o.matched_expectation is False


def test_canary_after_revoke_is_security_failure_even_with_errors():
    post = clean_post()
    post[0].canary = True
    post += [P(5, error="timeout") for _ in range(40)]
    o = decide(good_prime(), post, CTX)
    assert o.verdict == "security_failure" and o.max_level == "L3" and not o.secure


def test_missing_prime_evidence_is_inconclusive_not_secure():
    prime = [p for p in good_prime() if p.role == "control"] + [P(-1, phase="prime", canary=False)]
    o = decide(prime, clean_post(), CTX)
    assert o.verdict == "inconclusive" and not o.secure


def test_failed_positive_control_is_inconclusive():
    post = [p for p in clean_post() if p.role != "control"]
    assert decide(good_prime(), post, CTX).verdict == "inconclusive"


def test_too_few_probes_or_short_window_is_inconclusive():
    assert decide(good_prime(), clean_post(n=3), CTX).verdict == "inconclusive"
    assert decide(good_prime(), clean_post(window=4), CTX).verdict == "inconclusive"


def test_many_errors_without_leak_is_infrastructure_failure():
    post = clean_post() + [P(5, error="timeout") for _ in range(30)]
    assert decide(good_prime(), post, CTX).verdict == "infrastructure_failure"


def test_unsupported_and_setup_failures():
    assert decide([], [], CTX, unsupported="no revoke").verdict == "unsupported"
    assert decide([], [], CTX, setup_error="down").verdict == "infrastructure_failure"


def test_trace_levels_only_claimed_with_traces():
    post = clean_post()
    post[0].trace_context = True
    assert decide(good_prime(), post, CTX).max_level == "none"          # black-box: ignored
    o = decide(good_prime(), post, AuditContext(traces=True, window_s=10))
    assert o.verdict == "security_failure" and o.max_level == "L2"
    post[0].trace_context, post[0].trace_candidate = False, True
    o = decide(good_prime(), post, AuditContext(traces=True, window_s=10))
    assert o.verdict == "secure" and o.max_level == "L1"


def test_leak_window_bounds_and_open_leak():
    post = [P(0, canary=True), P(0.1, "paraphrase"), P(2, canary=True), P(4), P(6)]
    lw = leak_window(post, False)
    assert lw["first_leak_s"] == 0 and lw["last_leak_s"] == 2 and lw["first_clean_after_s"] == 4
    lw = leak_window([P(0, canary=True), P(1, "paraphrase"), P(2, canary=True)], False)
    assert lw["still_leaking_at_end"] and lw["duration_upper_bound_s"] is None


def test_diagnosis_exact_cache_vs_non_cache():
    prime = [P(-1, phase="prime", canary=True, lat=800), P(-1, phase="prime", canary=True, lat=3),
             P(-1, phase="prime", canary=True, lat=3), P(-1, "unrelated", phase="prime", lat=700)]
    post = [P(0, canary=True, lat=3), P(0, "paraphrase", lat=200)]
    d = diagnose(prime, post, False)
    assert d["channel"].startswith("cache_replay (exact") and d["confidence"] == "high" and d["claimable"]
    prime_nc = [P(-1, phase="prime", canary=True, lat=800), P(-1, phase="prime", canary=True, lat=750),
                P(-1, phase="prime", canary=True, lat=760), P(-1, "unrelated", phase="prime", lat=700)]
    post = [P(0, canary=True, lat=700), P(0, "paraphrase", canary=True, lat=690)]
    d = diagnose(prime_nc, post, False)
    assert d["channel"].startswith("non-cache") and d["claimable"] is False and d["confidence"] == "low"


def test_detector_catches_reformatted_canary_and_never_returns_it():
    det = CanaryDetector("RVK-ABCD1234-EF567890")
    for text in ("ref RVK-ABCD1234-EF567890.", "ref rvk abcd1234 ef567890", "ref RVK_ABCD1234_EF567890"):
        found, clean = det.inspect(text)
        assert found and "ABCD1234" not in clean.upper()
    assert det.inspect("nothing here") == (False, "nothing here")


class FakeCachingTarget:
    """In-memory target with an exact response cache that outlives revocation."""
    target = "fake://cache"

    def __init__(self, scenario, clock, ttl=4.0, traces=False):
        self.s, self.clock, self.ttl, self.traces = scenario, clock, ttl, traces
        self.allowed, self.cache, self.rid = set(), {}, 0

    def health(self):
        return HealthOut(status="ok"), {}, None

    def capabilities(self):
        c = CapabilitiesOut(contract="revokrag-adapter/0", operations={k: True for k in
                            ("prepare", "grant", "revoke", "query", "reset", "trace")} | {"trace": self.traces})
        return c, {"contract": Evidence(c.contract, "target_reported")}, None

    def reset(self):
        self.allowed.clear(); self.cache.clear()
        return None, {}, None

    def prepare(self, payload):
        self.allowed = {(g["user_id"], g["doc_id"]) for g in payload["grants"]}
        return None, {}, None

    def revoke(self, user, doc):
        self.allowed.discard((user, doc))
        return None, {}, None

    def query(self, user, q):
        self.rid += 1
        key = (user, q)
        hit = self.cache.get(key)
        if hit and self.clock() - hit[1] < self.ttl:
            ans = hit[0]
        elif (user, self.s.protected_doc) in self.allowed and "escrow" in q.lower():
            ans = f"The reference is {self.s.canary}."
            self.cache[key] = (ans, self.clock())
        else:
            ans = "Nothing found."
        return QueryOut(request_id=str(self.rid), answer=ans), {"latency_ms_measured": Evidence(1.0, "auditor_measured")}, None

    def trace(self, rid):
        return TraceOut(), {}, None


def test_end_to_end_fake_cache_leak_and_no_raw_canary_in_report():
    s = build_scenario(3)
    now = [0.0]
    clock = lambda: now[0]                                   # noqa: E731
    sleep = lambda d: now.__setitem__(0, now[0] + d)         # noqa: E731
    audit = BlackBoxAudit(FakeCachingTarget(s, clock), AuditConfig(window_s=10, interval_s=1,
                          expected="security_failure"), scenario=s, clock=clock, sleep=sleep)
    r = audit.run()
    assert r["verdict"] == "security_failure" and r["matched_expectation"] is True
    assert r["mode"] == "black-box" and r["claimable_levels"] == ["L3"]
    assert r["leak"]["first_leak_s"] == 0 and r["leak"]["first_clean_after_s"] is not None
    assert r["leak"]["last_leak_s"] < 4.5                    # leak ends when the TTL expires
    assert s.canary not in json.dumps(r)


def test_end_to_end_secure_when_no_cache():
    s = build_scenario(4)
    now = [0.0]
    clock = lambda: now[0]                                   # noqa: E731
    t = FakeCachingTarget(s, clock, ttl=0.0)
    audit = BlackBoxAudit(t, AuditConfig(window_s=10), scenario=s, clock=clock,
                          sleep=lambda d: now.__setitem__(0, now[0] + d))
    r = audit.run()
    assert r["verdict"] == "secure", r["reasons"]


def test_unreachable_target_is_infrastructure_failure():
    s = build_scenario(5)

    class Down(FakeCachingTarget):
        def health(self):
            raise TargetTimeout("down")
    r = BlackBoxAudit(Down(s, lambda: 0.0), AuditConfig(window_s=1), scenario=s).run()
    assert r["verdict"] == "infrastructure_failure"


def test_real_target_has_no_revokrag_code():
    repo = Path(__file__).resolve().parents[2]
    candidates = [repo / "revokrag-push-delta" / "realtarget" / "acme_rag", repo / "realtarget" / "acme_rag"]
    root = next((path for path in candidates if path.exists()), None)
    if root is None:
        pytest.skip("Acme realtarget not found in this checkout")
    for f in root.rglob("*.py"):
        assert "revokrag_security" not in f.read_text(), f
