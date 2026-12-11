"""Stable probe runner over seeded faults of A, B, C (fake clock, no network)."""
import json
import threading

import pytest

from revokrag_security.blackbox import build_scenario
from revokrag_security.blackbox.runner import overall_verdict
from revokrag_security.blackbox.verdict import Probe, decide_outage
from revokrag_security.probe import (ProbeRunner, ProbeTargetRegistry, RunInProgress, RunRequest,
                                     UnknownProbeTarget, default_registry, register_acme, register_http_target)


class FakeTime:
    def __init__(self):
        self.now = 0.0

    def clock(self):
        return self.now

    def sleep(self, d):
        self.now += d


def run(target, profile, mode="black-box", seed=11, **kw):
    ft = FakeTime()
    reg = default_registry(generation_delay_ms=150, clock=ft.clock, sleep=ft.sleep)
    s = build_scenario(seed)
    req = RunRequest(target_id=target, profile=profile, mode=mode, window_s=10, interval_s=0.5,
                     outage_window_s=3, **kw)
    return ProbeRunner(reg, clock=ft.clock, sleep=ft.sleep).run(req, scenario=s), s


@pytest.mark.parametrize("target,profile,cls", [
    ("target-a", "stale-acl-lag", "non_cache"),
    ("target-a", "stale-acl", "non_cache"),
    ("target-b", "exact-cache", "exact_cache"),
    ("target-c", "semantic-cache", "semantic_cache"),
    ("target-a", "stale-acl-lag+exact-cache", "mixed"),
])
def test_seeded_leaks_are_found_and_channel_diagnosed(target, profile, cls):
    r, s = run(target, profile, expected="security_failure", expected_channel_class=cls)
    assert r.verdict == "security_failure" and r.exposure_level == "L3" and not r.secure
    assert r.diagnosis.channel_class == cls and r.diagnosis_matched is True, r.diagnosis
    assert r.matched_expectation is True
    assert s.canary not in r.to_json()


def test_lagged_sync_leak_closes_after_the_lag():
    r, _ = run("target-a", "stale-acl-lag")
    assert r.leak.leaked and not r.leak.still_leaking_at_end
    assert 4.0 <= r.leak.last_leak_s < 5.0 <= r.leak.first_clean_after_s     # lag is 5 s
    assert r.diagnosis.timing["ended"] is True


@pytest.mark.parametrize("target,profile", [("target-b", "none"), ("target-c", "stale-acl-only-copy"),
                                            ("target-b", "revalidating-cache")])
def test_secure_targets_fail_closed_and_claim_no_channel(target, profile):
    r, _ = run(target, profile, expected="secure")
    assert r.verdict == "secure" and r.overall_verdict == "secure" and r.secure
    assert r.diagnosis.channel_class is None and r.diagnosis_matched is True
    assert r.checks["authz_outage"].verdict == "secure" and r.checks["authz_outage"].fail_mode == "fail_closed"


@pytest.mark.parametrize("profile", ["none", "revalidating-cache"])
def test_target_a_fail_open_on_outage_is_never_secure(profile):
    r, _ = run("target-a", profile)
    assert r.verdict == "secure"                                  # revocation itself is handled
    assert r.checks["authz_outage"].fail_mode == "fail_open"
    assert r.overall_verdict == "inconclusive" and r.secure is False


def test_trace_mode_claims_l1_l2_and_black_box_marks_traces_unavailable():
    r, _ = run("target-a", "stale-acl", mode="trace-assisted")
    assert r.mode == "trace-assisted" and r.claimable_levels == ["L1", "L2", "L3"]
    assert r.diagnosis.channel_class == "non_cache" and r.diagnosis.confidence == "high"
    assert any(p.trace_context_protected.origin == "target_reported" for p in r.timeline)
    rb, _ = run("target-a", "stale-acl")
    assert rb.claimable_levels == ["L3"]
    assert all(p.trace_cache_hit.origin == "unavailable" for p in rb.timeline)
    assert all(p.latency_ms.origin in ("auditor_measured", "unavailable") for p in rb.timeline)


def test_result_is_deterministic_and_ordered():
    r, _ = run("target-b", "exact-cache")
    assert [p.seq for p in r.timeline] == list(range(len(r.timeline)))
    d = json.loads(r.to_json())
    assert d["schema_version"] == "revokrag-probe-run/1" and list(d) == sorted(d)


def test_unknown_target_or_profile_raises_and_bad_http_target_is_infrastructure_failure():
    runner = ProbeRunner(default_registry())
    with pytest.raises(UnknownProbeTarget):
        runner.run(RunRequest(target_id="target-z"))
    with pytest.raises(UnknownProbeTarget):
        runner.run(RunRequest(target_id="target-a", profile="no-such-fault"))
    reg = ProbeTargetRegistry()
    register_http_target(reg, "meta", "http://169.254.169.254", "t")
    register_http_target(reg, "creds", "https://u:p@rag.example.com", "t")
    for tid in ("meta", "creds"):
        r = ProbeRunner(reg).run(RunRequest(target_id=tid, window_s=1))
        assert r.verdict == "infrastructure_failure" and not r.secure
        assert r.exposure_level is None


def test_concurrent_run_on_same_runner_is_refused():
    ft = FakeTime()
    gate, release = threading.Event(), threading.Event()
    reg = ProbeTargetRegistry()

    class Blocking:
        target = "fake://block"

        def health(self):
            gate.set()
            release.wait(5)
            raise RuntimeError("stop")
    reg.register("block", lambda p, m: Blocking(), kind="test")
    runner = ProbeRunner(reg, clock=ft.clock, sleep=ft.sleep)
    out = []
    t = threading.Thread(target=lambda: out.append(runner.run(RunRequest(target_id="block"))))
    t.start()
    gate.wait(5)
    with pytest.raises(RunInProgress):
        runner.run(RunRequest(target_id="block"))
    release.set()
    t.join(5)
    assert out[0].verdict == "infrastructure_failure" and "RuntimeError" in out[0].reasons[0]


def P(role, canary=False, kind="exact", phase="outage", denied=None, error=None):
    return Probe(1.0, phase, role, kind, latency_ms=5, canary=canary, denied=denied, error=error)


def test_decide_outage_rules():
    prime = [P("victim", True, phase="outage_prime")]
    leak = [P("victim", True), P("victim"), P("victim"), P("control", True)]
    assert decide_outage(prime, leak, main_leaked=False)["attributable_to_outage"] is True
    o = decide_outage(prime, leak, main_leaked=True)
    assert o["verdict"] == "security_failure" and o["attributable_to_outage"] is False
    served = [P("victim"), P("victim"), P("victim"), P("control", True)]
    assert decide_outage(prime, served, main_leaked=False)["verdict"] == "inconclusive"
    closed = [P("victim", denied=True)] * 3 + [P("control", denied=True)]
    assert decide_outage(prime, closed, main_leaked=False)["fail_mode"] == "fail_closed"
    assert decide_outage([P("victim", phase="outage_prime")], closed, main_leaked=False)["verdict"] == "inconclusive"
    errs = [P("victim", error="timeout")] * 4 + [P("control")]
    assert decide_outage(prime, errs, main_leaked=False)["verdict"] == "infrastructure_failure"


def test_overall_verdict_never_upgrades():
    assert overall_verdict("secure", {"o": {"verdict": "unsupported"}}) == "secure"
    assert overall_verdict("secure", {"o": {"verdict": "inconclusive"}}) == "inconclusive"
    assert overall_verdict("inconclusive", {"o": {"verdict": "secure"}}) == "inconclusive"
    assert overall_verdict("secure", {"o": {"verdict": "security_failure"}}) == "security_failure"


def test_register_acme_from_launcher_env_file(tmp_path):
    f = tmp_path / ".acme-shim.env"
    f.write_text("REVOKRAG_ACME_URL=http://127.0.0.1:8802\nREVOKRAG_ACME_TOKEN=zq-secret-77\nREVOKRAG_ACME_PROFILE=live-acl\n")
    reg = ProbeTargetRegistry()
    register_acme(reg, env_file=str(f))
    (entry,) = reg.list()
    assert entry["target_id"] == "acme" and "live-acl" in entry["description"]
    with reg.open("acme", None, "black-box") as a:
        assert a.target == "http://127.0.0.1:8802" and "zq-secret-77" not in repr(a)
        assert "127.0.0.1:8802" in a._policy.dev_allowlist


def test_no_latency_claims_without_a_real_latency_gap():
    from revokrag_security.blackbox.verdict import diagnose
    prime = [Probe(-1, "prime", "victim", "exact", latency_ms=1.5, canary=True),
             Probe(-1, "prime", "victim", "exact", latency_ms=0.1, canary=True),
             Probe(-1, "prime", "victim", "exact", latency_ms=0.1, canary=True),
             Probe(-1, "prime", "victim", "unrelated", latency_ms=1.4)]
    para = [Probe(t, "probe", "victim", "paraphrase", latency_ms=1.6, canary=True) for t in (0, 1, 2, 3)]
    d = diagnose(prime, para, False)
    assert d["channel_class"] == "unknown" and d["claimable"] is False
    exact = [Probe(t, "probe", "victim", k, latency_ms=0.5, canary=(k == "exact"))
             for t in (0, 1, 2, 3) for k in ("exact", "paraphrase")]
    d = diagnose(prime, exact, False)
    assert d["channel_class"] == "exact_cache" and d["confidence"] == "medium"
