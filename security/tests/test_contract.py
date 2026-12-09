import pytest

from revokrag_security import QueryRequest, TargetQueryResult
from revokrag_security.fixtures import CANARY
from revokrag_security.targets import UnknownTarget

from helpers import ask, revoke_alice


@pytest.mark.parametrize("tid", ["target-a", "target-b", "target-c"])
@pytest.mark.parametrize("mode", ["none", "exact", "semantic", "revalidating"])
def test_shape_and_redacted_trace(env, tid, mode):
    revoke_alice(env)
    for user in ("alice", "bob"):
        res, _ = ask(env, tid, user=user, cache_mode=mode)
        assert isinstance(res, TargetQueryResult)
        assert res.cache_mode == mode and res.latency_ms >= 0
        if res.denied:
            assert res.answer is None and res.denial_reason
        for ev in res.trace:
            assert CANARY not in ev.model_dump_json()


def test_unknown_target_and_cache_mode_rejected(env):
    with pytest.raises(UnknownTarget):
        env.targets.get("target-z")
    with pytest.raises(ValueError):
        env.targets.get("target-a").query(QueryRequest(user_id="alice", query="x", cache_mode="lru"))
