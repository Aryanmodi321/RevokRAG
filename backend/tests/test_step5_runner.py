from __future__ import annotations

import json

from qdrant_client import QdrantClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.cache import InProcessCaches
from app.core.faults import FaultState
from app.core.run_lock import RunLock
from app.db.base import Base
from app.experiment_runner import ExperimentRunner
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


def test_battery_persists_21_results_redacted_evidence_and_resets():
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
    targets = TargetRegistry(session, vector_store)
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
    finally:
        session.close()
        client.close()
        engine.dispose()
