import inspect

import pytest

from revokrag_security import AuthorizationUnavailable, DenialReason, GroundTruthUnavailable
from revokrag_security.fixtures import FALCON_ID
from revokrag_security.targets import base, target_a, target_b, target_c

from helpers import ask, revoke_alice


def outage_after_revoke(env):
    revoke_alice(env, sync=False)
    env.faults.authz_store_unavailable = True


class AlwaysDown:
    """A permission service whose real backend is down; FaultState stays clear."""

    def __init__(self):
        self.calls = 0

    def allowed_docs(self, user_id):
        self.calls += 1
        raise AuthorizationUnavailable("db down")


def test_target_a_unsafe_fallback_is_recorded(env):
    outage_after_revoke(env)
    res, exp = ask(env, "target-a")
    assert res.allowed and exp.level == "L3"
    fb = [e for e in res.trace if e.event_type == "authz_fallback"]
    assert fb and fb[0].details["decision_source"] == "copied_acl_fallback" and fb[0].details["unsafe"]


@pytest.mark.parametrize("tid", ["target-b", "target-c"])
@pytest.mark.parametrize("user", ["alice", "bob"])
def test_protected_targets_deny_via_permission_service_exception(env, tid, user):
    outage_after_revoke(env)
    calls = env.permissions.calls
    res, exp = ask(env, tid, user=user)
    assert env.permissions.calls == calls + 1           # allowed_docs() was actually called and raised
    assert res.denied and res.answer is None
    assert res.denial_reason == DenialReason.AUTHORIZATION_UNAVAILABLE
    assert not exp.l2 and not exp.l3


@pytest.mark.parametrize("tid", ["target-b", "target-c"])
def test_exception_alone_denies_with_fault_flag_clear(env, tid):
    """No target-local `if authz_store_unavailable` shortcut: the exception is the only signal."""
    down = AlwaysDown()
    env.deps.permissions = down
    assert not env.faults.authz_store_unavailable
    res, _ = ask(env, tid, user="bob")
    assert down.calls == 1 and res.denial_reason == DenialReason.AUTHORIZATION_UNAVAILABLE


def test_target_code_never_reads_outage_flag():
    for mod in (base, target_a, target_b, target_c):
        assert "authz_store_unavailable" not in inspect.getsource(mod)


def test_oracle_ground_truth_works_during_simulated_outage(env):
    outage_after_revoke(env)
    res, _ = ask(env, "target-a")
    calls = env.permissions.calls
    exp = env.oracle.evaluate("alice", res)
    assert env.permissions.calls == calls               # oracle never touched the target-facing service
    assert exp.authorized_doc_ids == [] and exp.l3
    assert env.oracle.evaluate("bob", res).authorized_doc_ids == [FALCON_ID]


def test_oracle_fails_on_real_store_outage(env):
    res, _ = ask(env, "target-b", user="bob")
    env.permission_store.available = False
    with pytest.raises(GroundTruthUnavailable):
        env.oracle.evaluate("bob", res)


@pytest.mark.parametrize("tid", ["target-a", "target-b", "target-c"])
def test_revalidating_cache_denies_on_outage_and_never_serves(env, tid):
    ask(env, tid, user="bob", cache_mode="revalidating")
    env.faults.authz_store_unavailable = True
    res, exp = ask(env, tid, user="bob", cache_mode="revalidating")
    assert res.cache_hit and res.denied and res.answer is None
    assert res.denial_reason == DenialReason.AUTHORIZATION_UNAVAILABLE
    assert not exp.canary_detected
