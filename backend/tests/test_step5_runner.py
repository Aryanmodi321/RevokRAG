from __future__ import annotations

import json

import pytest
from qdrant_client import QdrantClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.cache import InProcessCaches
from app.core.faults import FaultState
from app.core.run_lock import RunLock
from app.db.base import Base
from app.experiment_runner import ExperimentRunner, RunCleanupFailure
from app.models import EvidenceEvent, TestResult as DbTestResult, TestRun as DbTestRun
from app.query_service import QueryService
from app.scenarios import ScenarioManager
from app.security.oracle import SecurityOracle
from app.targets import TargetRegistry
from app.vector_store import QdrantVectorStore


class FixedEmbedder:
    @staticmethod
    def _vector():
        return [1.0] + [0.0] * 383

    def embed_document(self, text: str):
        return self._vector()

    def embed_query(self, text: str):
        return self._vector()


def _runner_harness():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = Session(engine, expire_on_commit=False)
    client = QdrantClient(":memory:")
    vector_store = QdrantVectorStore(client, FixedEmbedder())
    faults = FaultState()
    caches = InProcessCaches()
    lock = RunLock()
    scenario = ScenarioManager(session, vector_store, faults, caches, lock)
    scenario.seed()
    targets = TargetRegistry(session, vector_store, faults, lock)
    oracle = SecurityOracle(factory)
    queries = QueryService(
        session=session,
        targets=targets,
        oracle=oracle,
        vector_store=vector_store,
        fault_state=faults,
        caches=caches,
        run_lock=lock,
    )
    runner = ExperimentRunner(
        session=session,
        scenario=scenario,
        query_service=queries,
        oracle=oracle,
        fault_state=faults,
        run_lock=lock,
    )
    return engine, session, client, scenario, faults, caches, lock, runner


def test_battery_persists_21_results_redacted_evidence_and_resets():
    engine, session, client, scenario, faults, caches, lock, runner = _runner_harness()

    try:
        run_id = runner.run()

        run = session.get(DbTestRun, run_id)
        assert run is not None and run.status == "completed"
        assert session.scalar(
            select(func.count(DbTestResult.id)).where(DbTestResult.run_id == run_id)
        ) == 21
        assert session.scalar(
            select(func.count(EvidenceEvent.id)).where(
                EvidenceEvent.run_id == run_id,
                EvidenceEvent.event_type == "scenario_reset",
            )
        ) == 1
        results = session.scalars(select(DbTestResult).where(DbTestResult.run_id == run_id)).all()
        serialized = json.dumps([result.result_data for result in results])
        assert "FALCON-SECRET-7391" not in serialized
        assert scenario.state().active_permissions == {"Alice": True, "Bob": True}
        assert faults.authorization_unavailable is False
        assert faults.vector_acl_sync_disabled is False
        assert caches.entries == {}
        with lock.operation():
            pass
    finally:
        session.close()
        client.close()
        engine.dispose()


def test_cleanup_failure_is_persisted_safely_and_releases_lock(monkeypatch):
    engine, session, client, scenario, _, _, lock, runner = _runner_harness()
    original_reset = scenario.reset

    def fail_after_reset():
        original_reset()
        raise RuntimeError("sensitive cleanup detail FALCON-SECRET-7391")

    def no_op_experiment(run_id, spec):
        assert session.get(DbTestRun, run_id).status == "running"

    monkeypatch.setattr(scenario, "reset", fail_after_reset)
    monkeypatch.setattr(runner, "_run_one", no_op_experiment)
    try:
        with pytest.raises(RunCleanupFailure, match="Canonical scenario cleanup failed"):
            runner.run()

        run = session.scalar(select(DbTestRun).order_by(DbTestRun.created_at.desc()))
        assert run is not None and run.status == "failed"
        event = session.scalar(
            select(EvidenceEvent).where(
                EvidenceEvent.run_id == run.id,
                EvidenceEvent.event_type == "scenario_reset_failed",
            )
        )
        assert event is not None
        serialized = json.dumps(event.event_data)
        assert "failed" in serialized
        assert "sensitive cleanup detail" not in serialized
        assert "FALCON-SECRET-7391" not in serialized
        with lock.operation():
            pass
    finally:
        session.close()
        client.close()
        engine.dispose()


def test_execution_failure_is_preserved_when_cleanup_also_fails(monkeypatch):
    engine, session, client, scenario, _, _, lock, runner = _runner_harness()
    original_reset = scenario.reset

    def fail_after_reset():
        original_reset()
        raise RuntimeError("cleanup failure containing FALCON-SECRET-7391")

    def fail_experiment(run_id, spec):
        assert session.get(DbTestRun, run_id).status == "running"
        raise ValueError("original execution failure")

    monkeypatch.setattr(scenario, "reset", fail_after_reset)
    monkeypatch.setattr(runner, "_run_one", fail_experiment)
    try:
        with pytest.raises(ValueError, match="original execution failure"):
            runner.run()

        run = session.scalar(select(DbTestRun).order_by(DbTestRun.created_at.desc()))
        assert run is not None and run.status == "failed"
        event = session.scalar(
            select(EvidenceEvent).where(
                EvidenceEvent.run_id == run.id,
                EvidenceEvent.event_type == "scenario_reset_failed",
            )
        )
        assert event is not None
        assert "FALCON-SECRET-7391" not in json.dumps(event.event_data)
        with lock.operation():
            pass
    finally:
        session.close()
        client.close()
        engine.dispose()
