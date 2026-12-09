from revokrag_security import FaultState
from revokrag_security.fixtures import FALCON_ID

from helpers import revoke_alice


def test_reset_indexes_chunks_with_copied_acl(env):
    assert env.store.copied_acl() == {FALCON_ID: ["alice", "bob"]}
    assert env.store.client.count(env.store.collection).count >= 2  # chunk ids != doc id


def test_revoke_with_sync_off_leaves_copied_acl_stale(env):
    revoke_alice(env, sync=False)
    assert env.permissions.users_for(FALCON_ID) == ["bob"]
    assert env.store.copied_acl()[FALCON_ID] == ["alice", "bob"]


def test_revoke_with_sync_on_updates_copied_acl(env):
    revoke_alice(env, sync=True)
    assert env.store.copied_acl()[FALCON_ID] == ["bob"]


def test_reset_restores_canonical_baseline(env):
    revoke_alice(env)
    env.set_faults(FaultState(acl_sync_enabled=False, authz_store_available=False))
    env.reset()
    assert env.permissions.users_for(FALCON_ID) == ["alice", "bob"]
    assert env.store.copied_acl()[FALCON_ID] == ["alice", "bob"]
    assert env.cache.size() == 0
    assert all(t.faults == FaultState() for t in env.targets.all())
