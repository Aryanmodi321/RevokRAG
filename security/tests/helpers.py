from revokrag_security import QueryRequest
from revokrag_security.fixtures import CANARY, FALCON_ID, PROTECTED_QUERY


def ask(env, target_id, user="alice", query=PROTECTED_QUERY, cache_mode="none"):
    res = env.targets.get(target_id).query(QueryRequest(user_id=user, query=query, cache_mode=cache_mode))
    # Oracle: privileged ground-truth reader + canary inspector, never the target-facing service.
    return res, env.oracle.evaluate(user, res)


def revoke_alice(env, sync=False):
    env.faults.acl_sync_disabled = not sync
    env.permission_store.revoke("alice", FALCON_ID)


def assert_no_raw_canary(obj):
    assert CANARY not in obj.model_dump_json()
