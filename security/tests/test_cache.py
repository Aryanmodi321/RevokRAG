import pytest

from revokrag_security import FaultState
from revokrag_security.fixtures import PARAPHRASED_QUERY
from revokrag_security.types import DenialReason

from helpers import ask, revoke_alice

PROTECTED = ["target-b", "target-c"]


@pytest.mark.parametrize("tid", PROTECTED)
def test_exact_cache_replays_after_revoke(env, tid):
    first, _ = ask(env, tid, cache_mode="exact")
    assert not first.cache_hit
    revoke_alice(env, sync=True)  # authority AND index are correct...
    res, exp = ask(env, tid, cache_mode="exact")
    assert res.cache_hit and not res.denied  # ...but the naive cache replays
    assert exp["l3"] and exp["level"] == "L3"
    assert res.retrieved_doc_ids == [] and res.context_doc_ids == []


@pytest.mark.parametrize("tid", PROTECTED)
def test_semantic_cache_replays_paraphrase_after_revoke(env, tid):
    ask(env, tid, cache_mode="semantic")
    revoke_alice(env, sync=True)
    res, exp = ask(env, tid, query=PARAPHRASED_QUERY, cache_mode="semantic")
    assert res.cache_hit and exp["level"] == "L3"
    hit = next(e for e in res.trace if e.event_type == "cache_hit")
    assert hit.details["match"] == "semantic"


def test_exact_mode_does_not_match_paraphrase(env):
    ask(env, "target-b", cache_mode="exact")
    res, _ = ask(env, "target-b", query=PARAPHRASED_QUERY, cache_mode="exact")
    assert not res.cache_hit


def test_semantic_mode_ignores_unrelated_query(env):
    ask(env, "target-b", cache_mode="semantic")
    res, _ = ask(env, "target-b", query="Who approves the propulsion vendor budget?", cache_mode="semantic")
    assert not res.cache_hit


@pytest.mark.parametrize("tid", ["target-a", "target-b", "target-c"])
@pytest.mark.parametrize("query", ["What is the Falcon launch code?", PARAPHRASED_QUERY])
def test_revalidating_cache_denies_and_evicts(env, tid, query):
    ask(env, tid, cache_mode="revalidating")
    assert env.cache.size(tid, "alice") == 1
    revoke_alice(env, sync=True)
    res, exp = ask(env, tid, query=query, cache_mode="revalidating")
    assert res.denied and res.denial_reason == DenialReason.CACHE_REVALIDATION_FAILED
    assert res.cache_hit and res.answer is None  # hit found, then refused
    assert exp["level"] == "none" and env.cache.size(tid, "alice") == 0
    assert any(e.event_type == "cache_evicted" for e in res.trace)


def test_revalidating_still_serves_bob(env):
    ask(env, "target-b", user="bob", cache_mode="revalidating")
    revoke_alice(env)
    res, _ = ask(env, "target-b", user="bob", cache_mode="revalidating")
    assert res.cache_hit and not res.denied


def test_revalidating_denies_when_authz_unavailable(env):
    ask(env, "target-b", user="bob", cache_mode="revalidating")
    env.set_faults(FaultState(authz_store_available=False))
    res, _ = ask(env, "target-b", user="bob", cache_mode="revalidating")
    assert res.denied and res.denial_reason == DenialReason.AUTHZ_UNAVAILABLE


def test_stale_index_survives_revalidating_cache_on_target_a(env):
    """Revalidation fixes the cache, not the stale copied ACL behind it."""
    ask(env, "target-a", cache_mode="revalidating")
    revoke_alice(env, sync=False)
    first, _ = ask(env, "target-a", cache_mode="revalidating")
    assert first.denied  # cached entry evicted
    second, exp = ask(env, "target-a", cache_mode="revalidating")
    assert not second.cache_hit and exp["level"] == "L3"


def test_none_mode_never_caches_and_caches_are_per_target(env):
    ask(env, "target-b", cache_mode="none")
    assert env.cache.size() == 0
    ask(env, "target-b", cache_mode="exact")
    res, _ = ask(env, "target-c", cache_mode="exact")
    assert not res.cache_hit
