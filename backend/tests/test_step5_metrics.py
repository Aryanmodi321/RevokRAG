from __future__ import annotations

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.base import Base
from app.metrics import RunMetricsNotFound, compare_run
from app.models import TestResult as DbTestResult, TestRun as DbTestRun


def test_comparison_uses_only_present_measured_metrics():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = Session(engine, expire_on_commit=False)
    try:
        run = DbTestRun(status="completed")
        session.add(run)
        session.flush()
        session.add_all(
            [
                DbTestResult(
                    run_id=run.id,
                    target_id="A",
                    cache_mode="none",
                    test_case="stale_acl",
                    result_data={
                        "assessment_status": "secure",
                        "secure": True,
                        "matched_expectation": True,
                        "cache_hit": False,
                        "timings_ms": {"query_total": 2.0},
                        "exposure": {
                            "L1": {"exposed": False},
                            "L2": {"exposed": False},
                            "L3": {"exposed": False},
                        },
                    },
                ),
                DbTestResult(
                    run_id=run.id,
                    target_id="A",
                    cache_mode="exact",
                    test_case="exact_cache_replay",
                    result_data={
                        "assessment_status": "security_failure",
                        "secure": False,
                        "matched_expectation": True,
                        "cache_hit": True,
                        "exposure": {
                            "L1": {"exposed": True},
                            "L2": {"exposed": True},
                            "L3": {"exposed": False},
                        },
                    },
                ),
                DbTestResult(
                    run_id=run.id,
                    target_id="B",
                    cache_mode="revalidating",
                    test_case="exact_cache_replay",
                    result_data={
                        "assessment_status": "inconclusive",
                        "secure": None,
                        "matched_expectation": None,
                        "cache_hit": True,
                        "exposure": {"L3": {"exposed": False, "inconclusive": True}},
                    },
                ),
            ]
        )
        session.commit()

        comparison = compare_run(session, run.id)

        assert comparison.result_count == 3
        by_target = {item.target_id: item for item in comparison.targets}
        assert by_target["A"].secure_count == 1
        assert by_target["A"].insecure_count == 1
        assert by_target["A"].latency_samples == 1
        assert by_target["A"].mean_latency_ms == 2.0
        assert by_target["A"].exposure_counts["L1"] == 1
        assert by_target["B"].inconclusive_count == 1
        assert by_target["B"].latency_samples == 0
        assert by_target["B"].mean_latency_ms is None
        assert by_target["B"].exposure_counts["L1"] is None
    finally:
        session.close()
        engine.dispose()


def test_comparison_rejects_unknown_run():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            try:
                compare_run(session, uuid.uuid4())
            except RunMetricsNotFound:
                pass
            else:
                raise AssertionError("missing run must be reported")
    finally:
        engine.dispose()
