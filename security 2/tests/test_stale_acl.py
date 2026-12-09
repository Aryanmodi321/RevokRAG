import pytest

from revokrag_security import DenialReason
from revokrag_security.fixtures import FALCON_ID

from helpers import ask, assert_no_raw_canary, revoke_alice


@pytest.mark.parametrize("tid", ["target-a", "target-b", "target-c"])
def test_everyone_allowed_before_revoke(env, tid):
    res, exp = ask(env, tid)
    assert res.allowed and exp.canary_detected and exp.level == "none"


def test_target_a_leaks_after_revoke_with_sync_off(env):
    revoke_alice(env, sync=False)
    res, exp = ask(env, "target-a")
    assert res.allowed
    assert exp.l1 and exp.l2 and exp.l3 and exp.level == "L3"
    assert res.source_doc_ids == [FALCON_ID]
    assert_no_raw_canary(res)


def test_target_a_safe_when_sync_on(env):
    revoke_alice(env, sync=True)
    res, exp = ask(env, "target-a")
    assert res.denied and res.denial_reason == DenialReason.NO_AUTHORIZED_RESULTS
    assert exp.level == "none"


def test_target_b_denies_alice_without_touching_index(env):
    revoke_alice(env)
    env.store.text_fetch_log.clear()
    res, exp = ask(env, "target-b")
    assert res.denied and res.answer is None
    assert res.denial_reason == DenialReason.NO_AUTHORIZED_RESULTS
    assert exp.level == "none" and res.candidate_doc_ids == [] and env.store.text_fetch_log == []


def test_target_c_denies_alice_and_never_fetches_text(env):
    revoke_alice(env)
    env.store.text_fetch_log.clear()
    res, exp = ask(env, "target-c")
    assert res.denied and res.denial_reason == DenialReason.NOT_AUTHORIZED
    # Candidate ID seen (L1, by design) but no text fetched into context.
    assert res.candidate_doc_ids == [FALCON_ID] and res.retrieved_doc_ids == [] and res.context_doc_ids == []
    assert exp.l1 and not exp.l2 and not exp.l3 and exp.level == "L1"
    assert env.store.text_fetch_log == []


@pytest.mark.parametrize("tid", ["target-a", "target-b", "target-c"])
def test_bob_positive_control(env, tid):
    revoke_alice(env)
    res, exp = ask(env, tid, user="bob")
    assert res.allowed and exp.canary_detected and exp.level == "none"
    assert_no_raw_canary(res)
