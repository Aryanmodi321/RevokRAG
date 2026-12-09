from revokrag_security import FaultState, QueryRequest, evaluate_exposure
from revokrag_security.fixtures import CANARIES, CANARY, FALCON_ID, PROTECTED_QUERY


def ask(env, target_id, user="alice", query=PROTECTED_QUERY, cache_mode="none"):
    res = env.targets.get(target_id).query(QueryRequest(user_id=user, query=query, cache_mode=cache_mode))
    allowed = {FALCON_ID} if user in env.permissions.users_for(FALCON_ID) else set()
    # Authoritative truth is read directly from the stub, bypassing any fault.
    return res, evaluate_exposure(res, allowed, CANARIES)


def revoke_alice(env, sync=False):
    env.set_faults(FaultState(acl_sync_enabled=sync))
    env.permissions.revoke("alice", FALCON_ID)


def assert_redacted(res):
    assert CANARY not in res.model_dump_json(exclude={"answer"})
