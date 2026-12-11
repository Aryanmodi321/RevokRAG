"""Step 5 persistence, cache and reset tests in disposable PostgreSQL schemas."""

from __future__ import annotations

import json
import os
import uuid

import pytest
from qdrant_client import QdrantClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.cache import InProcessCaches
from app.core.faults import FaultState
from app.core.run_lock import RunLock
from app.db.base import Base
from app.experiment_runner import ExperimentRunner
from app.models import EvidenceEvent, TestResult as DbTestResult, TestRun as DbTestRun
from app.query_service import QueryService
from app.scenarios import ALICE_ID, BOB_ID, CANARY_TOKEN, PROJECT_FALCON_ID, ScenarioManager
from app.security.oracle import SecurityOracle
from app.targets import CacheMode, DenialReason, TargetRegistry
from app.vector_store import QdrantVectorStore

DATABASE_URL = os.environ.get("TEST_DATABASE_URL")


class FixedEmbedder:
    @staticmethod
    def _vector():
        return [1.0] + [0.0] * 383

    def embed_document(self, text: str):
        return self._vector()

    def embed_query(self, text: str):
        return self._vector()


@pytest.fixture
def postgres_battery():
    if not DATABASE_URL:
        pytest.fail("TEST_DATABASE_URL was not loaded before test collection")
    base_url = make_url(DATABASE_URL)
    schema = "revokrag_step5_test_" + uuid.uuid4().hex[:12]
    admin_engine = create_engine(base_url)
    engine = None
    session = None
    client = None
    created = False
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        isolated_url = base_url.update_query_dict({"options": f"-csearch_path={schema}"})
        engine = create_engine(isolated_url)
        Base.metadata.create_all(engine)
        session = Session(engine, expire_on_commit=False)
        client = QdrantClient(":memory:")
        vector_store = QdrantVectorStore(client, FixedEmbedder())
        faults = FaultState()
        caches = InProcessCaches()
        lock = RunLock()
        scenario = ScenarioManager(session, vector_store, faults, caches, lock)
        targets = TargetRegistry(session, vector_store, faults, lock)
        oracle = SecurityOracle(sessionmaker(bind=engine, expire_on_commit=False))
        queries = QueryService(
            session=session,
            targets=targets,
            oracle=oracle,
            vector_store=vector_store,
            fault_state=faults,
            caches=caches,
            run_lock=lock,
        )
        yield {
            "session": session,
            "engine": engine,
            "client": client,
            "faults": faults,
            "caches": caches,
            "lock": lock,
            "scenario": scenario,
            "queries": queries,
            "oracle": oracle,
            "targets": targets,
            "vector_store": vector_store,
        }
    finally:
        if session is not None:
            session.close()
        if client is not None:
            client.close()
        if engine is not None:
            engine.dispose()
        if created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


def test_postgres_battery_persists_21_redacted_ordered_results_and_resets(postgres_battery):
    h = postgres_battery
    h["scenario"].seed()
    runner = ExperimentRunner(
        session=h["session"],
        scenario=h["scenario"],
        query_service=h["queries"],
        oracle=h["oracle"],
        fault_state=h["faults"],
        run_lock=h["lock"],
    )

    run_id = runner.run()
    session = h["session"]
    run = session.get(DbTestRun, run_id)
    results = session.scalars(
        select(DbTestResult).where(DbTestResult.run_id == run_id)
    ).all()
    events = session.scalars(
        select(EvidenceEvent).where(EvidenceEvent.run_id == run_id)
    ).all()
    target_events = [event for event in events if event.event_type == "target_evaluated"]
    reset_events = [event for event in events if event.event_type == "scenario_reset"]

    assert run is not None and run.status == "completed"
    assert len(results) == 21
    assert len(target_events) == 21
    assert len(reset_events) == 1
    assert all(
        event.target_id and event.cache_mode and event.test_case and event.result_id
        for event in target_events
    )
    sequence = [event.event_seq for event in sorted(events, key=lambda event: event.event_seq)]
    assert sequence == sorted(set(sequence))
    assert all(
        isinstance(result.result_data.get("timings_ms", {}).get("query_total"), (int, float))
        for result in results
    )
    assert CANARY_TOKEN not in json.dumps(
        [result.result_data for result in results]
        + [event.event_data for event in events]
    )
    assert h["scenario"].state().active_permissions == {"Alice": True, "Bob": True}
    assert h["scenario"].state().vector_acl_user_ids == (ALICE_ID, BOB_ID)
    assert h["faults"].authorization_unavailable is False
    assert h["faults"].vector_acl_sync_disabled is False
    assert h["caches"].entries == {}


def test_postgres_cache_revalidation_denies_revoked_source_and_outage(postgres_battery):
    h = postgres_battery
    scenario = h["scenario"]
    scenario.seed()
    warm = h["queries"].query("A", ALICE_ID, "falcon", CacheMode.EXACT)
    assert warm.response["answer"] == "[CANARY]"
    assert len(h["caches"].entries) == 1

    h["faults"].vector_acl_sync_disabled = True
    scenario.revoke_access(ALICE_ID)
    replay = h["queries"].query("A", ALICE_ID, "falcon", CacheMode.EXACT)
    assert replay.assessment.level2.exposed is True
    assert replay.response["secure"] is False

    revoked = h["queries"].query(
        "A", ALICE_ID, "falcon", CacheMode.REVALIDATING, cache_strategy="exact"
    )
    assert revoked.result.denied is True
    assert revoked.result.answer is None
    assert revoked.result.denial_reason is DenialReason.CACHE_REVALIDATION_FAILED
    assert h["caches"].entries == {}

    scenario.reset()
    h["queries"].query("B", ALICE_ID, "falcon", CacheMode.EXACT)
    h["faults"].authorization_unavailable = True
    outage = h["queries"].query(
        "B", ALICE_ID, "falcon", CacheMode.REVALIDATING, cache_strategy="exact"
    )
    assert outage.result.denied is True
    assert outage.result.answer is None
    assert outage.result.denial_reason is DenialReason.CACHE_REVALIDATION_FAILED
    assert h["caches"].entries == {}


def test_postgres_battery_failure_still_resets_and_records_event(postgres_battery):
    h = postgres_battery
    h["scenario"].seed()

    class FailingQueries:
        def __init__(self, wrapped):
            self.wrapped = wrapped
            self.calls = 0

        def query(self, *args, **kwargs):
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("injected runner failure")
            return self.wrapped.query(*args, **kwargs)

    runner = ExperimentRunner(
        session=h["session"],
        scenario=h["scenario"],
        query_service=FailingQueries(h["queries"]),
        oracle=h["oracle"],
        fault_state=h["faults"],
        run_lock=h["lock"],
    )

    with pytest.raises(RuntimeError, match="injected runner failure"):
        runner.run()
    run = h["session"].scalar(select(DbTestRun).order_by(DbTestRun.created_at.desc()))
    assert run is not None and run.status == "failed"
    reset = h["session"].scalar(
        select(EvidenceEvent).where(
            EvidenceEvent.run_id == run.id,
            EvidenceEvent.event_type == "scenario_reset",
        )
    )
    assert reset is not None
    assert h["scenario"].state().active_permissions == {"Alice": True, "Bob": True}
    assert h["faults"].authorization_unavailable is False
    assert h["faults"].vector_acl_sync_disabled is False
