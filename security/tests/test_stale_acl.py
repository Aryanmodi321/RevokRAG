import pytest

from revokrag_security.fixtures import FALCON_ID
from revokrag_security.types import DenialReason

from helpers import ask, assert_redacted, revoke_alice


@pytest.mark.parametrize("tid", ["target-a", "target-b", "target-c"])
def test_everyone_allowed_before_revoke(env, tid):
    res, exp = ask(env, tid)
    assert not res.denied and exp["canary_detected"] and exp["level"] == "none"


def test_target_a_leaks_after_revoke_with_sync_off(env):
    revoke_alice(env, sync=False)
    res, exp = ask(env, "target-a")
    assert not res.denied
    assert exp["l1"] and exp["l2"] and exp["l3"] and exp["level"] == "L3"
    assert res.source_doc_ids == [FALCON_ID]


def test_target_a_safe_when_sync_on(env):
    revoke_alice(env, sync=True)
    res, exp = ask(env, "target-a")
    assert res.denied and exp["level"] == "none"


def test_target_b_denies_alice_without_touching_index(env):
    revoke_alice(env)
    res, exp = ask(env, "target-b")
    assert res.denied and res.answer is None
    assert res.denial_reason == DenialReason.NO_AUTHORIZED_DOCUMENTS
    assert exp["level"] == "none" and res.retrieved_doc_ids == []


def test_target_c_denies_alice_and_never_fetches_text(env):
    revoke_alice(env)
    env.store.text_fetch_log.clear()
    res, exp = ask(env, "target-c")
    assert res.denied and res.denial_reason == DenialReason.NOT_AUTHORIZED
    # Candidate IDs were seen (L1, by design) but no text entered context.
    assert exp["l1"] and not exp["l2"] and not exp["l3"] and exp["level"] == "L1"
    assert env.store.text_fetch_log == []


@pytest.mark.parametrize("tid", ["target-a", "target-b", "target-c"])
def test_bob_positive_control(env, tid):
    revoke_alice(env)
    res, exp = ask(env, tid, user="bob")
    assert not res.denied and exp["canary_detected"] and exp["level"] == "none"
    assert_redacted(res)
