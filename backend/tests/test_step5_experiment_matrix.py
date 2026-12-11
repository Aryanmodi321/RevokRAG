from collections import Counter

from app.experiment_runner import experiment_matrix
from app.targets.protocol import CacheMode


def test_battery_has_exactly_21_unique_required_configurations():
    matrix = experiment_matrix()

    assert len(matrix) == 21
    assert len({(item.test_case, item.cache_mode, item.target_id) for item in matrix}) == 21
    assert Counter(item.test_case for item in matrix) == {
        "stale_acl": 3,
        "authz_outage": 3,
        "authorized_user_control": 3,
        "exact_cache_replay": 6,
        "semantic_cache_replay": 6,
    }
    assert all(item.target_id in {"A", "B", "C"} for item in matrix)
    assert {
        item.cache_mode
        for item in matrix
        if item.test_case == "exact_cache_replay"
    } == {CacheMode.EXACT, CacheMode.REVALIDATING}
    assert {
        item.cache_mode
        for item in matrix
        if item.test_case == "semantic_cache_replay"
    } == {CacheMode.SEMANTIC, CacheMode.REVALIDATING}
