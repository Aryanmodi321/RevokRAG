import pytest

from revokrag_security import (CANARY_MARKER, DenialReason, FaultState, QueryRequest,
                               TargetQueryResult)
from revokrag_security.cache import CacheEntry
from revokrag_security.fixtures import CANARY
from revokrag_security.targets import UnknownTarget

from helpers import ask, assert_no_raw_canary, revoke_alice


def test_denial_reason_is_frozen_uppercase_str_enum():
    assert issubclass(DenialReason, str)
    assert {r.value for r in DenialReason} == {
        "AUTHORIZATION_UNAVAILABLE", "NOT_AUTHORIZED", "NO_AUTHORIZED_RESULTS", "CACHE_REVALIDATION_FAILED"}
    assert all(r.name == r.value for r in DenialReason)


def test_one_shared_fault_state_instance(env):
    f = env.faults
    assert isinstance(f, FaultState) and set(f.model_dump()) == {"acl_sync_disabled", "authz_store_unavailable"}
    assert env.permission_store.faults is f and env.permissions._faults is f and env.deps.faults is f
    assert all(t.faults is f for t in env.targets.all())
    f.authz_store_unavailable = True                     # one mutation, seen everywhere
    assert all(t.faults.authz_store_unavailable for t in env.targets.all())
    env.reset()
    assert env.faults is f and not f.authz_store_unavailable   # cleared in place


def test_set_faults_removed(env):
    assert not hasattr(env, "set_faults")
    assert not any(hasattr(t, "set_faults") for t in env.targets.all())
    assert not hasattr(env.permission_store, "set_faults")


@pytest.mark.parametrize("tid", ["target-a", "target-b", "target-c"])
@pytest.mark.parametrize("mode", ["none", "exact", "semantic", "revalidating"])
def test_result_shape_and_no_raw_canary_anywhere(env, tid, mode):
    revoke_alice(env)
    for user in ("alice", "bob"):
        res, _ = ask(env, tid, user=user, cache_mode=mode)
        assert isinstance(res, TargetQueryResult)
        assert res.target_id == tid and res.cache_mode == mode and res.latency_ms >= 0
        assert res.allowed is (not res.denied)
        if res.denied:
            assert res.answer is None and isinstance(res.denial_reason, DenialReason)
        else:
            assert res.denial_reason is None
        assert_no_raw_canary(res)                 # answer, trace, everything


def test_bob_answer_is_sanitized_after_internal_detection(env):
    res, exp = ask(env, "target-b", user="bob")
    assert res.canary_redacted and CANARY_MARKER in res.answer and CANARY not in res.answer
    det = env.inspector.detections[res.request_id]
    assert det.raw_canary_detected and det.origin == "generated"
    assert exp.canary_detected and exp.level == "none"     # authorized: not an exposure


@pytest.mark.parametrize("mode", ["exact", "semantic", "revalidating"])
def test_cache_entries_never_hold_raw_canary(env, mode):
    for tid in ("target-a", "target-b", "target-c"):
        ask(env, tid, user="bob", cache_mode=mode)
    entries = [e for bucket in env.cache._entries.values() for e in bucket]
    assert entries and all(CANARY not in e.answer and CANARY_MARKER in e.answer for e in entries)
    assert all((e.query_embedding is not None) == (mode != "exact") for e in entries)


def test_cache_refuses_raw_canary(env):
    with pytest.raises(ValueError):
        env.cache.store(CacheEntry("target-b", "bob", "q", f"code {CANARY}", ["project-falcon"]))


def test_unknown_target_and_cache_mode_rejected(env):
    with pytest.raises(UnknownTarget):
        env.targets.get("target-z")
    with pytest.raises(ValueError):
        env.targets.get("target-a").query(QueryRequest(user_id="alice", query="x", cache_mode="lru"))
