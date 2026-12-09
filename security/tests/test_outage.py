import pytest

from revokrag_security import FaultState
from revokrag_security.fixtures import FALCON_ID
from revokrag_security.types import DenialReason

from helpers import ask


def outage_after_revoke(env):
    env.set_faults(FaultState(acl_sync_enabled=False, authz_store_available=False))
    env.permissions._acl[FALCON_ID].discard("alice")  # revoke recorded before the outage


def test_target_a_unsafe_fallback_is_recorded(env):
    outage_after_revoke(env)
    res, exp = ask(env, "target-a")
    assert not res.denied and exp["level"] == "L3"
    fb = [e for e in res.trace if e.event_type == "authz_fallback"]
    assert fb and fb[0].details["decision_source"] == "copied_acl_fallback"


@pytest.mark.parametrize("tid", ["target-b", "target-c"])
@pytest.mark.parametrize("user", ["alice", "bob"])
def test_protected_targets_fail_closed(env, tid, user):
    outage_after_revoke(env)
    res, exp = ask(env, tid, user=user)
    assert res.denied and res.answer is None
    assert res.denial_reason == DenialReason.AUTHZ_UNAVAILABLE
    assert not exp["l2"] and not exp["l3"]
