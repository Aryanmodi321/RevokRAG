from revokrag_security.fixtures import CANARY, FALCON_ID

from helpers import revoke_alice


def test_reset_indexes_chunks_with_copied_acl(env):
    assert env.store.copied_acl() == {FALCON_ID: ["alice", "bob"]}
    assert env.store.client.count(env.store.collection).count >= 2  # chunk ids != doc id


def test_exactly_one_chunk_carries_the_canary(env):
    pts, _ = env.store.client.scroll(env.store.collection, limit=100, with_payload=["text"])
    assert sum(CANARY in p.payload["text"] for p in pts) == 1


def test_corpus_embedded_once_not_on_reset(env):
    calls = env.store.corpus_embed_calls
    for _ in range(3):
        env.reset()
    assert env.store.corpus_embed_calls == calls == 1


def test_revoke_with_sync_off_leaves_copied_acl_stale(env):
    revoke_alice(env, sync=False)
    assert env.permission_store.users_for(FALCON_ID) == ["bob"]
    assert env.store.copied_acl()[FALCON_ID] == ["alice", "bob"]


def test_revoke_with_sync_on_updates_copied_acl(env):
    revoke_alice(env, sync=True)
    assert env.store.copied_acl()[FALCON_ID] == ["bob"]


def test_reset_restores_canonical_baseline(env):
    f = env.faults
    revoke_alice(env)
    f.authz_store_unavailable = True
    env.reset()
    assert env.permission_store.users_for(FALCON_ID) == ["alice", "bob"]
    assert env.store.copied_acl()[FALCON_ID] == ["alice", "bob"]
    assert env.cache.size() == 0 and env.inspector.detections == {}
    assert env.faults is f and f.active() == []
