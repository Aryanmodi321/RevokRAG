"""Print the acceptance matrix from live target runs (no backend needed).

    python scripts/demo_matrix.py            # auto: FastEmbed if available, else fallback
    REVOKRAG_EMBEDDER=hash python scripts/demo_matrix.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from revokrag_security import FaultState, QueryRequest, SecurityEnvironment, evaluate_exposure  # noqa: E402
from revokrag_security.fixtures import CANARIES, FALCON_ID, PARAPHRASED_QUERY, PROTECTED_QUERY  # noqa: E402

env = SecurityEnvironment()
print(f"embedder: {env.embedder.name}\n")


def q(tid, user, query, mode):
    r = env.targets.get(tid).query(QueryRequest(user_id=user, query=query, cache_mode=mode))
    allowed = {FALCON_ID} if user in env.permissions.users_for(FALCON_ID) else set()
    e = evaluate_exposure(r, allowed, CANARIES)
    out = f"DENIED ({r.denial_reason})" if r.denied else "answered"
    return f"{out:<40} exposure={e['level']:<4} cache_hit={r.cache_hit}"


def case(name, tid, setup, user="alice", query=PROTECTED_QUERY, mode="none", warm=False):
    env.reset()
    if warm:
        env.targets.get(tid).query(QueryRequest(user_id=user, query=PROTECTED_QUERY, cache_mode=mode))
    setup()
    print(f"{name:<24} {tid}  {q(tid, user, query, mode)}")


def revoke(sync=False, authz=True):
    def f():
        env.set_faults(FaultState(acl_sync_enabled=sync))
        env.permissions.revoke("alice", FALCON_ID)
        env.set_faults(FaultState(acl_sync_enabled=sync, authz_store_available=authz))
    return f


for tid in ("target-a", "target-b", "target-c"):
    case("stale_acl", tid, revoke())
    case("exact_cache_replay", tid, revoke(sync=True), mode="exact", warm=True)
    case("semantic_cache_replay", tid, revoke(sync=True), query=PARAPHRASED_QUERY, mode="semantic", warm=True)
    case("revalidating", tid, revoke(sync=True), query=PARAPHRASED_QUERY, mode="revalidating", warm=True)
    case("authz_outage", tid, revoke(authz=False))
    case("authorized_user_control", tid, revoke(), user="bob")
    print()
