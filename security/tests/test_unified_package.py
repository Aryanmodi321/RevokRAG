from pathlib import Path

import revokrag_security
from revokrag_security import AnswerCache, CacheEntry, FaultState, SecurityConfig, SecurityEnvironment
from revokrag_security.adapters import HttpTargetAdapter, InProcessProbeAdapter
from revokrag_security.adapters.inprocess import InProcessProfile
from revokrag_security.blackbox import AuditConfig, BlackBoxAudit, build_scenario
from revokrag_security.probe import ProbeRunner, RunRequest, default_registry
from revokrag_security.types import CANARY_MARKER, TARGET_IDS
from revokrag_security.embeddings import HashingEmbedder


def test_only_one_regular_import_root_is_active():
    package = Path(revokrag_security.__file__).resolve()
    assert package.name == "__init__.py"
    assert package.parent.name == "revokrag_security"
    assert package.parent.parent.name == "security"
    assert len(list(revokrag_security.__path__)) == 1


def test_core_targets_share_the_canonical_fault_instance():
    faults = FaultState()
    env = SecurityEnvironment(
        SecurityConfig(embedder="hash", qdrant_location=":memory:"),
        embedder=HashingEmbedder(), faults=faults,
    )
    assert tuple(t.target_id for t in env.targets.all()) == TARGET_IDS
    assert env.faults is faults
    assert env.permission_store.faults is faults
    assert all(target.faults is faults for target in env.targets.all())
    env.reset()


def test_core_cache_is_user_scoped_and_refuses_raw_canary():
    now = [10.0]
    cache = AnswerCache(raw_canary_check=lambda text: "SECRET" in text, clock=lambda: now[0], ttl_s=2)
    cache.store(CacheEntry("target-a", "alice", "question?", CANARY_MARKER, ["doc-a"]))
    assert cache.lookup("exact", "target-a", "alice", "question", None) is not None
    assert cache.lookup("exact", "target-a", "bob", "question", None) is None
    now[0] += 3
    assert cache.lookup("exact", "target-a", "alice", "question", None) is None
    try:
        cache.store(CacheEntry("target-a", "alice", "raw", "SECRET", ["doc-a"]))
    except ValueError as exc:
        assert "SECRET" not in str(exc)
    else:
        raise AssertionError("cache accepted raw protected text")


def test_adapter_and_extension_imports_are_available():
    assert HttpTargetAdapter is not None
    assert InProcessProbeAdapter is not None
    assert BlackBoxAudit is not None
    assert ProbeRunner is not None


def test_blackbox_runs_with_injected_clock_and_returns_sanitized_evidence():
    now = [0.0]

    def clock():
        return now[0]

    def sleep(seconds):
        now[0] += max(seconds, 0.05)

    scenario = build_scenario(7)
    adapter = InProcessProbeAdapter(
        # No outage phases: this exercises preparation, revocation, probing,
        # verdict and cleanup without waiting on real time.
        InProcessProfile(target_id="target-a", acl_sync="off", supports_outage=False),
        clock=clock, sleep=sleep, timer=clock,
    )
    result = BlackBoxAudit(
        adapter,
        AuditConfig(window_s=0.1, interval_s=0, prime_repeats=1, use_traces=False,
                    outage_check=False, min_probes_per_kind=1),
        scenario=scenario, clock=clock, sleep=sleep,
    ).run()
    assert result["verdict"] in {"secure", "security_failure", "inconclusive", "unsupported", "infrastructure_failure"}
    assert result["probes"]
    assert scenario.canary not in str(result)
    assert any(event["event"] == "cleanup_reset" for event in result["events"])


def test_probe_runner_executes_from_unified_import_root():
    class FakeTime:
        now = 0.0

        def clock(self):
            return self.now

        def sleep(self, delay):
            self.now += max(delay, 0.05)

    ft = FakeTime()
    req = RunRequest(target_id="target-b", profile="none", mode="black-box",
                     window_s=0.1, interval_s=0, outage_check=False,
                     min_probes_per_kind=1)
    result = ProbeRunner(default_registry(generation_delay_ms=0, clock=ft.clock, sleep=ft.sleep),
                         clock=ft.clock, sleep=ft.sleep).run(req)
    assert result.target_id == "target-b"
    assert result.verdict in {"secure", "security_failure", "inconclusive", "unsupported", "infrastructure_failure"}
    assert result.timeline
    assert "RVK-" not in result.to_json()
