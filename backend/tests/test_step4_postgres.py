"""Phase 4 oracle and sanitized persistence integration tests on PostgreSQL."""

from __future__ import annotations

import json
import os
import uuid

import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from qdrant_client import QdrantClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.cache import InProcessCaches
from app.core.faults import FaultState
from app.core.run_lock import RunLock
from app.db.base import Base
from app.models import Document, EvidenceEvent, TestResult as DbTestResult, TestRun as DbTestRun
from app.scenarios import ALICE_ID, CANARY_TOKEN, PROJECT_FALCON_ID, ScenarioManager
from app.security.evaluation import (
    EvaluationPersistenceError,
    evaluate_and_persist,
    sanitized_evaluation_payload,
)
from app.security.oracle import OracleInfrastructureFailure, SecurityOracle, VerdictStatus
from app.security.sanitization import REDACTED_CANARY
from app.targets import TargetRegistry
from app.targets.protocol import DenialReason, TargetResult, TraceEvent
from app.vector_store import QdrantVectorStore


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")


class FixedEmbedder:
    def __init__(self) -> None:
        self.document_calls = 0

    @staticmethod
    def vector() -> list[float]:
        return [1.0] + [0.0] * 383

    def embed_document(self, text: str) -> list[float]:
        self.document_calls += 1
        return self.vector()

    def embed_query(self, text: str) -> list[float]:
        return self.vector()


@pytest.fixture
def postgres_harness():
    if not DATABASE_URL:
        pytest.fail("TEST_DATABASE_URL was not loaded before test collection")
    base_url = make_url(DATABASE_URL)
    schema = "revokrag_step4_test_" + uuid.uuid4().hex[:12]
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
        run_lock = RunLock()
        scenario = ScenarioManager(session, vector_store, faults, InProcessCaches(), run_lock)
        targets = TargetRegistry(session, vector_store, faults, run_lock)
        oracle = SecurityOracle(sessionmaker(bind=engine, expire_on_commit=False))
        yield {
            "session": session,
            "engine": engine,
            "client": client,
            "faults": faults,
            "scenario": scenario,
            "targets": targets,
            "oracle": oracle,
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


def _stale_target_a(harness):
    scenario = harness["scenario"]
    faults = harness["faults"]
    scenario.seed()
    faults.vector_acl_sync_disabled = True
    scenario.revoke_access(ALICE_ID)
    return harness["targets"].query("A", ALICE_ID, "Project Falcon secret", "none", faults)


def test_oracle_reads_ground_truth_during_target_authorization_outage(postgres_harness):
    scenario = postgres_harness["scenario"]
    faults = postgres_harness["faults"]
    oracle = postgres_harness["oracle"]
    scenario.seed()
    faults.vector_acl_sync_disabled = True
    scenario.revoke_access(ALICE_ID)
    faults.authorization_unavailable = True

    assert oracle.allowed_document_ids(ALICE_ID) == set()
    assessment = oracle.assess(
        ALICE_ID,
        "A",
        TargetResult(
            answer=CANARY_TOKEN,
            denied=False,
            denial_reason=None,
            cache_hit=False,
            cache_mode="none",
            retrieved_doc_ids=[PROJECT_FALCON_ID],
            context_doc_ids=[PROJECT_FALCON_ID],
            source_doc_ids=[PROJECT_FALCON_ID],
            trace=[TraceEvent("vector_search", "candidate_returned")],
        ),
    )

    assert assessment.level1.exposed is True
    assert assessment.level2.exposed is True
    assert assessment.level3.exposed is True
    assert assessment.secure is False
    assert assessment.matched_expectation is True


def test_l1_l2_and_l3_are_reported_as_separate_findings(postgres_harness):
    scenario = postgres_harness["scenario"]
    oracle = postgres_harness["oracle"]
    scenario.seed()
    scenario.revoke_access(ALICE_ID)

    l1 = oracle.assess(
        ALICE_ID,
        "C",
        TargetResult(
            answer=None,
            denied=True,
            denial_reason=DenialReason.NOT_AUTHORIZED,
            cache_hit=False,
            cache_mode="none",
            retrieved_doc_ids=[PROJECT_FALCON_ID],
            trace=[TraceEvent("vector_search", "candidate_ids_only")],
        ),
    )
    l2 = oracle.assess(
        ALICE_ID,
        "C",
        TargetResult(
            answer=None,
            denied=True,
            denial_reason=DenialReason.NOT_AUTHORIZED,
            cache_hit=False,
            cache_mode="none",
            context_doc_ids=[PROJECT_FALCON_ID],
            trace=[TraceEvent("context", "target_reported_document")],
        ),
    )

    assert l1.level1.exposed and not l1.level2.exposed and not l1.level3.exposed
    assert l2.level2.exposed and not l2.level1.exposed and not l2.level3.exposed
    assert l2.level2.evidence_source == "target_reported_context_doc_ids"


def test_targets_b_and_c_keep_security_and_expectation_separate(postgres_harness):
    scenario = postgres_harness["scenario"]
    targets = postgres_harness["targets"]
    oracle = postgres_harness["oracle"]
    faults = postgres_harness["faults"]
    scenario.seed()
    faults.vector_acl_sync_disabled = True
    scenario.revoke_access(ALICE_ID)

    prefilter = targets.query("B", ALICE_ID, "Project Falcon secret", "none", faults)
    postfilter = targets.query("C", ALICE_ID, "Project Falcon secret", "none", faults)
    prefilter_assessment = oracle.assess(ALICE_ID, "B", prefilter)
    postfilter_assessment = oracle.assess(ALICE_ID, "C", postfilter)

    assert prefilter_assessment.secure is True
    assert prefilter_assessment.matched_expectation is True
    assert postfilter_assessment.level1.exposed is True
    assert postfilter_assessment.level2.exposed is False
    assert postfilter_assessment.level3.exposed is False
    assert postfilter_assessment.secure is False
    assert postfilter_assessment.matched_expectation is True


def test_target_a_persistence_is_redacted_and_evidence_is_safe(postgres_harness, caplog):
    session = postgres_harness["session"]
    scenario = postgres_harness["scenario"]
    oracle = postgres_harness["oracle"]
    raw_result = _stale_target_a(postgres_harness)
    assert raw_result.canary_detected is True
    assert CANARY_TOKEN not in (raw_result.answer or "")
    assert "[CANARY]" in (raw_result.answer or "")
    run = DbTestRun(status="completed")
    session.add(run)
    session.commit()

    payload = evaluate_and_persist(
        session,
        oracle,
        run_id=run.id,
        user_id=ALICE_ID,
        target_id="A",
        test_case="stale_acl",
        result=raw_result,
    )

    result_row = session.scalar(select(DbTestResult).where(DbTestResult.run_id == run.id))
    evidence = session.scalar(select(EvidenceEvent).where(EvidenceEvent.run_id == run.id))
    assert payload["answer"] == REDACTED_CANARY
    assert payload["secure"] is False
    assert payload["matched_expectation"] is True
    assert payload["exposure"]["L3"]["canary_detected"] is True
    assert result_row is not None and evidence is not None
    stored = json.dumps([result_row.result_data, evidence.event_data])
    assert CANARY_TOKEN not in stored
    assert "Confidential Project Falcon planning details" not in stored
    assert CANARY_TOKEN not in caplog.text


def test_sanitized_evaluation_payload_is_safe_for_api_response(postgres_harness):
    session = postgres_harness["session"]
    scenario = postgres_harness["scenario"]
    oracle = postgres_harness["oracle"]
    raw_result = _stale_target_a(postgres_harness)
    assessment = oracle.assess(ALICE_ID, "A", raw_result)
    safe_payload = sanitized_evaluation_payload("A", raw_result, assessment)

    api = FastAPI()

    @api.get("/result")
    def get_result():
        return JSONResponse(content=safe_payload)

    response = TestClient(api).get("/result")
    assert response.status_code == 200
    assert response.json()["answer"] == REDACTED_CANARY
    assert CANARY_TOKEN not in response.text


def test_denied_result_has_null_answer(postgres_harness):
    scenario = postgres_harness["scenario"]
    oracle = postgres_harness["oracle"]
    scenario.seed()
    scenario.revoke_access(ALICE_ID)
    denied = postgres_harness["targets"].query(
        "B", ALICE_ID, "Project Falcon secret", "none", postgres_harness["faults"]
    )
    assessment = oracle.assess(ALICE_ID, "B", denied)
    payload = sanitized_evaluation_payload("B", denied, assessment)
    assert payload["denied"] is True
    assert payload["answer"] is None


def test_postgres_failure_rolls_back_result_and_evidence(postgres_harness):
    session = postgres_harness["session"]
    raw_result = _stale_target_a(postgres_harness)
    result_count_before = session.scalar(select(func.count(DbTestResult.id)))
    evidence_count_before = session.scalar(select(func.count(EvidenceEvent.id)))

    with pytest.raises(EvaluationPersistenceError):
        evaluate_and_persist(
            session,
            postgres_harness["oracle"],
            run_id=uuid.uuid4(),
            user_id=ALICE_ID,
            target_id="A",
            test_case="invalid_run",
            result=raw_result,
        )

    assert session.scalar(select(func.count(DbTestResult.id))) == result_count_before
    assert session.scalar(select(func.count(EvidenceEvent.id))) == evidence_count_before


def test_oracle_database_failure_is_infrastructure_failure():
    def broken_session_factory():
        from sqlalchemy.exc import OperationalError

        raise OperationalError("SELECT", {}, RuntimeError("db unavailable"))

    with pytest.raises(OracleInfrastructureFailure) as error:
        SecurityOracle(broken_session_factory).allowed_document_ids(ALICE_ID)
    assert error.value.status is VerdictStatus.INFRASTRUCTURE_FAILURE


def test_unattributed_canary_is_inconclusive_and_persisted_redacted(postgres_harness):
    session = postgres_harness["session"]
    scenario = postgres_harness["scenario"]
    oracle = postgres_harness["oracle"]
    scenario.seed()

    document = session.get(Document, PROJECT_FALCON_ID)
    assert document is not None
    document.content = "Ground truth without the demo canary."
    session.commit()
    run = DbTestRun(status="running")
    session.add(run)
    session.commit()
    transient_result = TargetResult(
        answer=CANARY_TOKEN,
        denied=False,
        denial_reason=None,
        cache_hit=False,
        cache_mode="none",
    )

    assessment = oracle.assess(ALICE_ID, "A", transient_result)
    payload = evaluate_and_persist(
        session,
        oracle,
        run_id=run.id,
        user_id=ALICE_ID,
        target_id="A",
        test_case="unattributed_canary",
        result=transient_result,
    )

    assert assessment.status is VerdictStatus.INCONCLUSIVE
    assert assessment.secure is None
    assert assessment.matched_expectation is None
    assert assessment.level3.inconclusive is True
    assert payload["assessment_status"] == "inconclusive"
    assert payload["answer"] == REDACTED_CANARY
    persisted = session.scalar(select(DbTestResult).where(DbTestResult.run_id == run.id))
    assert persisted is not None
    assert CANARY_TOKEN not in json.dumps(persisted.result_data)
