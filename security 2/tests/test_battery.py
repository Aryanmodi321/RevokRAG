from collections import Counter

import pytest

from revokrag_security import BatteryRunner, experiments
from revokrag_security.fixtures import CANARY, FALCON_ID


def test_exact_21_experiment_matrix():
    specs = experiments()
    assert len(specs) == 21 and len({s.experiment_key for s in specs}) == 21
    by_case = Counter((s.test_case, s.cache_mode) for s in specs)
    assert by_case == {
        ("stale_acl", "none"): 3, ("authz_outage", "none"): 3, ("authorized_user_control", "none"): 3,
        ("exact_cache_replay", "exact"): 3, ("exact_cache_replay", "revalidating"): 3,
        ("semantic_cache_replay", "semantic"): 3, ("semantic_cache_replay", "revalidating"): 3,
    }
    assert all(Counter(s.target_id for s in specs).get(t) == 7 for t in ("target-a", "target-b", "target-c"))


@pytest.fixture
def results(env):
    return BatteryRunner(env).run()


def test_every_experiment_matches_expectation(results):
    bad = [r.experiment_key for r in results if not r.matched_expectation]
    assert bad == []


def test_secure_vs_matched_expectation(results):
    r = {x.experiment_key: x for x in results}
    for key in ("stale_acl:none:target-a", "authz_outage:none:target-a",
                "exact_cache_replay:exact:target-b", "semantic_cache_replay:semantic:target-c"):
        assert not r[key].secure and r[key].matched_expectation
        assert r[key].label == "Vulnerable (as expected)"
    for key in ("stale_acl:none:target-b", "stale_acl:none:target-c", "authz_outage:none:target-b",
                "authorized_user_control:none:target-a",
                "exact_cache_replay:revalidating:target-a", "semantic_cache_replay:revalidating:target-c"):
        assert r[key].secure and r[key].label == "Secure"


def test_bob_positive_control_and_eviction(results):
    for x in results:
        if x.test_case != "authz_outage":
            assert x.positive_control_passed is True, x.experiment_key
        if x.cache_mode == "revalidating":
            assert x.cache_evicted, x.experiment_key


def test_results_never_contain_raw_canary(results):
    assert all(CANARY not in x.model_dump_json() for x in results)


def _fingerprint(results):
    return [(x.experiment_key, x.probe.denied, x.probe.denial_reason, x.probe.cache_hit,
             x.exposure.level, x.positive_control_passed, x.secure, x.matched_expectation)
            for x in results]


def test_deterministic_and_repeatable_after_reset(env):
    runner = BatteryRunner(env)
    assert _fingerprint(runner.run()) == _fingerprint(runner.run())
    assert runner.events[-1]["event_type"] == "scenario_reset"


def test_canonical_state_restored_even_on_failure(env, monkeypatch):
    runner = BatteryRunner(env)
    real = runner.run_one

    def boom(spec):
        if spec.test_case == "authz_outage":
            env.faults.authz_store_unavailable = True
            raise RuntimeError("experiment crashed")
        return real(spec)

    monkeypatch.setattr(runner, "run_one", boom)
    with pytest.raises(RuntimeError):
        runner.run()
    assert env.faults.active() == [] and env.cache.size() == 0
    assert env.permission_store.users_for(FALCON_ID) == ["alice", "bob"]
    assert not runner.lock.locked()


def test_battery_lock_rejects_concurrent_run(env):
    runner = BatteryRunner(env)
    runner.lock.acquire()
    with pytest.raises(RuntimeError):
        runner.run()
