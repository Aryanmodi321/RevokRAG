"""HTTP acceptance checks using real PostgreSQL and disposable schemas."""

from __future__ import annotations

import json
import os
import secrets
import uuid

import pytest
from fastapi.testclient import TestClient
from qdrant_client import QdrantClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.api.v1.dependencies import ApiServices, get_api_services, get_vector_store
from app.cache import InProcessCaches
from app.core.faults import FaultState, get_fault_state
from app.core.config import get_settings
from app.core.run_lock import RunLock, get_run_lock
from app.db.base import Base
from app.db.session import get_db
from app.experiment_runner import ExperimentRunner
from app.main import create_app
from app.models import EvidenceEvent, TestResult as DbTestResult, TestRun as DbTestRun
from app.query_service import QueryService
from app.scenarios import ALICE_ID, BOB_ID, CANARY_TOKEN, PROJECT_FALCON_ID, ScenarioManager
from app.security.oracle import OracleInfrastructureFailure, SecurityOracle
from app.targets.registry import TargetRegistry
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
def api_client(monkeypatch):
    if not DATABASE_URL:
        pytest.fail("TEST_DATABASE_URL was not loaded before test collection")

    reader_token = secrets.token_urlsafe(32)
    operator_token = secrets.token_urlsafe(32)
    monkeypatch.setenv("REVOKRAG_READER_TOKEN", reader_token)
    monkeypatch.setenv("REVOKRAG_OPERATOR_TOKEN", operator_token)
    get_settings.cache_clear()

    base_url = make_url(DATABASE_URL)
    schema = "revokrag_api_test_" + uuid.uuid4().hex[:12]
    admin_engine = create_engine(base_url)
    engine = None
    client = None
    session = None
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
        query_service = QueryService(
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
            query_service=query_service,
            oracle=oracle,
            fault_state=faults,
            run_lock=lock,
        )
        services = ApiServices(
            session, vector_store, faults, caches, lock, scenario, targets, oracle, query_service, runner
        )
        app = create_app()
        app.dependency_overrides[get_api_services] = lambda: services
        app.dependency_overrides[get_db] = lambda: session
        app.dependency_overrides[get_vector_store] = lambda: vector_store
        app.dependency_overrides[get_fault_state] = lambda: faults
        app.dependency_overrides[get_run_lock] = lambda: lock
        with TestClient(app, headers={"Authorization": f"Bearer {operator_token}"}) as test_client:
            yield {
                "client": test_client,
                "app": app,
                "services": services,
                "session": session,
                "reader_headers": {"Authorization": f"Bearer {reader_token}"},
                "operator_headers": {"Authorization": f"Bearer {operator_token}"},
            }
    finally:
        if client is not None:
            client.close()
        if session is not None:
            session.close()
        if engine is not None:
            engine.dispose()
        if created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()
        get_settings.cache_clear()


def test_api_health_status_openapi_and_cors(api_client):
    client = api_client["client"]
    assert client.get("/health").status_code == 200
    assert client.get("/api/v1/state").status_code == 200
    assert client.get("/openapi.json").status_code == 200
    paths = client.get("/openapi.json").json()["paths"]
    assert "/api/v1/runs" in paths
    assert "/api/v1/compare" in paths
    assert "/api/v1/metrics" in paths
    assert "/api/v1/suites" in paths
    schemas = client.get("/openapi.json").json()["components"]["schemas"]
    assert schemas["Verdict"]["enum"] == [
        "secure",
        "security_failure",
        "inconclusive",
        "unsupported",
        "infrastructure_failure",
    ]
    assert schemas["ExposureLevel"]["enum"] == ["none", "L1", "L2", "L3"]
    assert "contract" in schemas["QueryResponse"]["properties"]
    openapi = client.get("/openapi.json").json()
    assert "RevokRAGBearer" in openapi["components"]["securitySchemes"]
    state_operation = openapi["paths"]["/api/v1/state"]["get"]
    assert state_operation["security"] == [
        {"RevokRAGBearer": []}
    ]
    assert state_operation["responses"]["401"]["content"]["application/json"]["schema"]["$ref"] == "#/components/schemas/ErrorResponse"
    assert client.get("/api/v1/state").status_code == 200
    assert "evidence" in schemas["EvidenceResponse"]["properties"]
    evidence_schema = schemas["EvidenceResponse"]["properties"]["evidence"]
    assert any(
        choice.get("$ref") == "#/components/schemas/StructuredEvidence"
        for choice in evidence_schema.get("anyOf", [])
    )
    assert {
        "trace_ids",
        "retrieved_ids",
        "context_ids",
        "source_ids",
        "cache_mode",
        "cache_hit",
        "denied",
        "denial_reason",
        "timings_ms",
        "oracle_result",
        "provenance",
    }.issubset(schemas["StructuredEvidence"]["properties"])
    assert {
        "run_id",
        "experiment_id",
        "target_id",
        "profile",
        "scenario",
        "started_at",
        "completed_at",
        "verdict",
        "exposure_level",
        "matched_expectation",
        "leak_timeline",
        "diagnosis_cause",
        "diagnosis_confidence",
        "diagnosis_evidence",
        "capability_coverage",
        "warnings",
        "evidence",
    }.issubset(schemas["ResultContract"]["properties"])
    assert "422" in paths["/api/v1/query"]["post"]["responses"]
    assert (
        paths["/api/v1/query"]["post"]["responses"]["422"]["content"]["application/json"]["schema"]["$ref"]
        == "#/components/schemas/ErrorResponse"
    )
    assert schemas["ErrorCode"]["enum"] == [
        "validation_error",
        "not_found",
        "conflict",
        "infrastructure_failure",
        "request_error",
    ]
    assert {"acl_sync_disabled", "authz_store_unavailable"}.issubset(
        schemas["FaultUpdate"]["properties"]
    )
    assert {"vector_acl_sync_disabled", "authorization_unavailable"}.issubset(
        schemas["FaultResponse"]["properties"]
    )
    cors = client.options(
        "/api/v1/state",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert cors.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "*" not in cors.headers.get("access-control-allow-origin", "")


def test_authentication_roles_target_scenario_suite_and_empty_metrics(api_client):
    unauthenticated = TestClient(api_client["app"])
    assert unauthenticated.get("/api/v1/targets").status_code == 401
    assert unauthenticated.get("/api/v1/state").status_code == 401
    assert unauthenticated.post("/api/v1/runs").status_code == 401
    invalid = TestClient(
        api_client["app"], headers={"Authorization": "Bearer invalid-test-token"}
    )
    assert invalid.get("/api/v1/targets").status_code == 401

    client = api_client["client"]
    reader = api_client["reader_headers"]
    assert client.get("/api/v1/targets", headers=reader).status_code == 200
    assert client.get("/api/v1/scenarios", headers=reader).status_code == 200
    assert client.get("/api/v1/runs", headers=reader).status_code == 200
    assert client.get("/api/v1/metrics", headers=reader).json() == {
        "total_runs": 0,
        "secure_runs": 0,
        "security_failure_runs": 0,
        "inconclusive_runs": 0,
        "unsupported_runs": 0,
        "infrastructure_failure_runs": 0,
        "unclassified_runs": 0,
        "verdict_distribution": {
            "secure": 0,
            "security_failure": 0,
            "inconclusive": 0,
            "unsupported": 0,
            "infrastructure_failure": 0,
        },
        "exposure_distribution": {"none": 0, "L1": 0, "L2": 0, "L3": 0},
    }
    assert client.get("/api/v1/targets/A/health", headers=reader).json() == {
        "target_id": "A", "health": "unknown"
    }
    assert client.get("/api/v1/targets/A/capabilities", headers=reader).json()["capabilities"]
    assert client.get("/api/v1/targets/A/profile", headers=reader).json()["profile"] is None
    suites = client.get("/api/v1/suites", headers=reader).json()
    assert suites[0]["suite_id"] == "baseline-21" and suites[0]["configuration_count"] == 21
    assert suites[1]["suite_id"] == "post-revocation-probe-audit"
    assert suites[1]["available"] is True and suites[1]["configuration_count"] is None
    assert suites[1]["reason_unavailable"] is None

    assert client.post("/api/v1/reset", headers=reader).status_code == 403
    assert client.post("/api/v1/scenarios/revocation-demo/seed", headers=reader).status_code == 403
    assert client.post("/api/v1/scenarios/revocation-demo/prepare", headers=reader).status_code == 403
    assert client.post("/api/v1/scenarios/revocation-demo/reset", headers=reader).status_code == 403
    assert client.post("/api/v1/faults", json={"acl_sync_disabled": True}, headers=reader).status_code == 403
    permission_body = {"user_id": str(ALICE_ID), "document_id": str(PROJECT_FALCON_ID)}
    assert client.post("/api/v1/permissions/grant", json=permission_body, headers=reader).status_code == 403
    assert client.post("/api/v1/permissions/revoke", json=permission_body, headers=reader).status_code == 403
    assert client.post("/api/v1/runs", headers=reader).status_code == 403
    assert client.post("/api/v1/query", json={"target_id": "A", "user_id": str(ALICE_ID), "query": "Falcon"}, headers=reader).status_code == 403

    prepared = client.post("/api/v1/scenarios/revocation-demo/prepare")
    assert prepared.status_code == 200
    reset = client.post("/api/v1/scenarios/revocation-demo/reset")
    assert reset.status_code == 200
    assert client.get("/api/v1/suites/unavailable", headers=reader).status_code == 404

    started = client.post("/api/v1/runs")
    assert started.status_code == 200 and started.json()["result_count"] == 21
    run_id = started.json()["run_id"]
    assert client.get(f"/api/v1/runs/{run_id}", headers=reader).status_code == 200
    assert client.get(f"/api/v1/runs/{run_id}/results", headers=reader).status_code == 200
    assert client.get(f"/api/v1/runs/{run_id}/events", headers=reader).status_code == 200
    assert client.get("/api/v1/compare", params={"run_id": run_id}, headers=reader).status_code == 200
    assert client.get("/api/v1/batteries", headers=reader).status_code == 200
    metrics = client.get("/api/v1/metrics", headers=reader).json()
    assert metrics["total_runs"] == 1
    assert metrics["security_failure_runs"] == 1
    assert metrics["verdict_distribution"]["secure"] + metrics["verdict_distribution"]["security_failure"] == 21
    assert sum(metrics["exposure_distribution"].values()) > 0


def test_scenario_seed_reset_and_permission_routes(api_client):
    client = api_client["client"]
    seeded = client.post("/api/v1/scenarios/revocation-demo/seed")
    assert seeded.status_code == 200
    assert seeded.json()["active_permissions"] == {"Alice": True, "Bob": True}
    assert client.get("/api/v1/scenarios").json()[0]["scenario_id"] == "revocation-demo"
    assert client.post("/api/v1/scenarios/unknown/seed").status_code == 404

    payload = {"user_id": str(ALICE_ID), "document_id": str(PROJECT_FALCON_ID)}
    granted = client.post("/api/v1/permissions/grant", json=payload)
    assert granted.status_code == 200 and granted.json()["is_active"] is True
    assert client.get("/api/v1/permissions", params={"user_id": str(ALICE_ID)}).json()["allowed_document_ids"] == [str(PROJECT_FALCON_ID)]
    revoked = client.post("/api/v1/permissions/revoke", json=payload)
    assert revoked.status_code == 200
    assert revoked.json() == {"authoritative_updated": True, "vector_acl_synced": True}
    assert client.get("/api/v1/state").json()["active_permissions"]["Alice"] is False
    reset = client.post("/api/v1/reset")
    assert reset.status_code == 200 and reset.json()["active_permissions"]["Alice"] is True


def test_faults_targets_validation_and_lock_conflicts(api_client):
    client = api_client["client"]
    targets = client.get("/api/v1/targets").json()
    assert [target["target_id"] for target in targets] == ["A", "B", "C"]
    assert all(target["adapter_type"] == "reference" for target in targets)
    assert all(target["profile"] is None for target in targets)
    assert all(target["mode"] == "trace" for target in targets)
    assert all(target["health"] == "unknown" for target in targets)
    assert all("query" in target["capabilities"] for target in targets)
    assert client.get("/api/v1/targets/B").json()["authorization_strategy"].startswith("PostgreSQL")
    assert client.get("/api/v1/targets/B").json()["adapter_type"] == "reference"
    assert client.get("/api/v1/targets/D").status_code == 404
    assert len(client.get("/api/v1/batteries").json()) == 21
    assert client.post("/api/v1/query", json={"target_id": "D", "user_id": str(ALICE_ID), "query": "secret"}).status_code == 422
    assert client.post("/api/v1/faults", json={"unknown_fault": True}).status_code == 422
    enabled = client.post("/api/v1/faults", json={"authorization_unavailable": True})
    assert enabled.status_code == 200
    assert enabled.json()["authorization_unavailable"] is True
    assert enabled.json()["authz_store_unavailable"] is True
    assert client.get("/api/v1/faults").json()["authorization_unavailable"] is True
    assert client.get("/api/v1/faults").json()["authz_store_unavailable"] is True
    reset = client.post("/api/v1/reset").json()
    assert reset["authorization_unavailable"] is False
    assert reset["authz_store_unavailable"] is False
    canonical = client.post(
        "/api/v1/faults",
        json={"authz_store_unavailable": True, "acl_sync_disabled": True},
    )
    assert canonical.status_code == 200
    assert canonical.json()["authorization_unavailable"] is True
    assert canonical.json()["vector_acl_sync_disabled"] is True
    assert client.get("/api/v1/state").json()["authz_store_unavailable"] is True
    assert client.get("/api/v1/state").json()["acl_sync_disabled"] is True
    client.post("/api/v1/reset")

    with api_client["services"].run_lock.battery():
        conflict = client.post(
            "/api/v1/permissions/grant",
            json={"user_id": str(ALICE_ID), "document_id": str(PROJECT_FALCON_ID)},
        )
        assert conflict.status_code == 409
        assert client.post("/api/v1/reset").status_code == 409
        assert client.post("/api/v1/faults", json={"authorization_unavailable": True}).status_code == 409
        assert client.post(
            "/api/v1/query",
            json={"target_id": "A", "user_id": str(ALICE_ID), "query": "Falcon", "cache_mode": "exact"},
        ).status_code == 409
        assert client.post("/api/v1/runs").status_code == 409


def test_query_denials_are_http_200_and_responses_are_sanitized(api_client):
    client = api_client["client"]
    client.post("/api/v1/scenarios/revocation-demo/seed")
    query_body = {"target_id": "A", "user_id": str(ALICE_ID), "query": "Falcon", "cache_mode": "none"}
    allowed = client.post("/api/v1/query", json=query_body)
    assert allowed.status_code == 200
    assert allowed.json()["answer"] == "[CANARY]"
    assert allowed.json()["secure"] is True
    assert allowed.json()["assessment_status"] == allowed.json()["contract"]["verdict"]
    assert allowed.json()["contract"]["exposure_level"] == "none"
    assert allowed.json()["contract"]["matched_expectation"] is False
    assert allowed.json()["contract"]["evidence"]["trace_ids"] is None

    client.post("/api/v1/faults", json={"vector_acl_sync_disabled": True})
    partial = client.post(
        "/api/v1/permissions/revoke",
        json={"user_id": str(ALICE_ID), "document_id": str(PROJECT_FALCON_ID)},
    )
    assert partial.status_code == 200
    assert partial.json() == {"authoritative_updated": True, "vector_acl_synced": False}
    vulnerable = client.post("/api/v1/query", json=query_body)
    assert vulnerable.status_code == 200 and vulnerable.json()["secure"] is False
    assert vulnerable.json()["contract"]["verdict"] == "security_failure"
    assert vulnerable.json()["contract"]["exposure_level"] == "L3"
    assert vulnerable.json()["contract"]["matched_expectation"] is True
    assert CANARY_TOKEN not in json.dumps(vulnerable.json())
    blocked = client.post("/api/v1/query", json={**query_body, "target_id": "B"})
    assert blocked.status_code == 200
    assert blocked.json()["denied"] is True and blocked.json()["answer"] is None
    assert blocked.json()["contract"]["verdict"] == "secure"
    assert blocked.json()["contract"]["matched_expectation"] is True


def test_query_infrastructure_failure_returns_503(api_client, monkeypatch):
    client = api_client["client"]
    client.post("/api/v1/scenarios/revocation-demo/seed")
    def fail(*args, **kwargs):
        raise OracleInfrastructureFailure("private internal detail")
    monkeypatch.setattr(api_client["services"].query_service, "query", fail)
    response = client.post(
        "/api/v1/query",
        json={"target_id": "B", "user_id": str(BOB_ID), "query": "Falcon"},
    )
    assert response.status_code == 503
    assert response.json()["code"] == "infrastructure_failure"
    assert response.json()["verdict"] == "infrastructure_failure"
    assert "private internal detail" not in response.text


def test_full_battery_results_comparison_and_ordered_redacted_evidence(api_client):
    client = api_client["client"]
    client.post("/api/v1/scenarios/revocation-demo/seed")
    response = client.post("/api/v1/runs")
    assert response.status_code == 200
    run = response.json()
    assert run["status"] == "completed" and run["result_count"] == 21
    run_id = run["run_id"]
    assert client.get(f"/api/v1/runs/{run_id}").json()["result_count"] == 21
    assert len(client.get(f"/api/v1/runs/{run_id}/results").json()) == 21
    results = client.get(f"/api/v1/runs/{run_id}/results").json()
    assert results[0]["contract"]["run_id"] == run_id
    assert results[0]["contract"]["scenario"] == "revocation-demo"
    assert results[0]["contract"]["experiment_id"] is None
    assert results[0]["contract"]["diagnosis_cause"] is None
    single = client.get(f"/api/v1/runs/{run_id}/results/{results[0]['result_id']}")
    assert single.status_code == 200
    assert single.json()["contract"] == results[0]["contract"]
    events = client.get(f"/api/v1/runs/{run_id}/events").json()
    sequences = [event["event_seq"] for event in events]
    assert sequences == sorted(sequences) and len(sequences) == len(set(sequences))
    evaluated = next(event for event in events if event["event_type"] == "target_evaluated")
    assert evaluated["evidence"]["oracle_result"] in {
        "secure",
        "security_failure",
        "inconclusive",
        "unsupported",
        "infrastructure_failure",
    }
    assert "provenance" in evaluated["evidence"]
    reset_event = next(event for event in events if event["event_type"] == "scenario_reset")
    assert reset_event["evidence"] is None
    assert reset_event["event_data"]["scenario_id"] == "revocation-demo"
    assert CANARY_TOKEN not in json.dumps(results + events)
    comparison = client.get("/api/v1/compare", params={"run_id": run_id})
    assert comparison.status_code == 200
    assert comparison.json()["result_count"] == 21
    assert all(target["mean_latency_ms"] is None or target["mean_latency_ms"] >= 0 for target in comparison.json()["targets"])
    assert len(client.get("/api/v1/runs").json()) == 1


def test_failed_battery_returns_infrastructure_status_and_canonically_resets(api_client, monkeypatch):
    client = api_client["client"]
    client.post("/api/v1/scenarios/revocation-demo/seed")
    service = api_client["services"].query_service
    original = service.query
    calls = 0
    def fail_second(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("injected test failure")
        return original(*args, **kwargs)
    monkeypatch.setattr(service, "query", fail_second)
    response = client.post("/api/v1/runs")
    assert response.status_code == 503
    state = client.get("/api/v1/state").json()
    assert state["active_permissions"] == {"Alice": True, "Bob": True}
    assert state["authorization_unavailable"] is False
    failed_run = api_client["session"].scalar(select(DbTestRun))
    assert failed_run is not None and failed_run.status == "failed"
    assert api_client["session"].scalar(
        select(EvidenceEvent).where(
            EvidenceEvent.run_id == failed_run.id,
            EvidenceEvent.event_type == "scenario_reset",
        )
    ) is not None
    assert client.get("/api/v1/metrics").json()["infrastructure_failure_runs"] == 1


def test_invalid_payload_and_missing_run_validation(api_client):
    client = api_client["client"]
    invalid = client.post(
        "/api/v1/query",
        json={"target_id": "A", "user_id": CANARY_TOKEN, "query": ""},
    )
    assert invalid.status_code == 422
    assert invalid.json()["code"] == "validation_error"
    assert CANARY_TOKEN not in invalid.text
    assert client.post("/api/v1/faults", json={}).status_code == 422
    missing = str(uuid.uuid4())
    assert client.get(f"/api/v1/runs/{missing}").status_code == 404
    assert client.get("/api/v1/compare", params={"run_id": missing}).status_code == 404


@pytest.mark.parametrize(
    "legacy_data",
    [
        {"answer": None, "denied": True},
        {"assessment_status": "legacy_unrecognized", "answer": None, "denied": True},
    ],
    ids=["missing-status", "unrecognized-status"],
)
def test_run_result_endpoint_returns_unknown_legacy_verdict_as_null(api_client, legacy_data):
    session = api_client["session"]
    run = DbTestRun(status="completed", configuration={"scenario_id": "revocation-demo"})
    session.add(run)
    session.commit()
    result = DbTestResult(
        run_id=run.id,
        target_id="A",
        cache_mode="none",
        test_case="legacy_case",
        result_data=legacy_data,
    )
    session.add(result)
    session.commit()

    response = api_client["client"].get(f"/api/v1/runs/{run.id}/results/{result.id}")
    assert response.status_code == 200
    payload = response.json()
    assert payload["contract"]["verdict"] is None
    assert payload["contract"]["exposure_level"] is None
    assert payload["result_data"] == legacy_data
