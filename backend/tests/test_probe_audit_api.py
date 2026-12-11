from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import select

from app.experiment_runner import experiment_matrix
from app.models import Document, EvidenceEvent, Permission, TestResult as DbTestResult, TestRun as DbTestRun, User
from tests.test_api_acceptance import api_client


@pytest.mark.parametrize("target_id", ["A", "B", "C"])
def test_probe_audit_persists_sanitized_result_and_cleans_scenario(api_client, target_id):
    client = api_client["client"]
    response = client.post("/api/v1/probe-audits", json={
        "target_id": target_id, "mode": "trace-assisted", "cache_mode": "none",
        "window_s": 0.1, "interval_s": 0, "outage_check": False,
        "min_probes_per_kind": 1,
    })
    assert response.status_code == 200, response.text
    started = response.json()
    assert started["suite_id"] == "post-revocation-probe-audit"
    assert started["status"] == "completed"
    assert started["verdict"] in {"security_failure", "inconclusive", "secure", "infrastructure_failure"}
    run_id = uuid.UUID(started["run_id"])
    session = api_client["services"].session
    run = session.get(DbTestRun, run_id)
    assert run is not None and run.status == "completed"
    assert run.configuration["suite_id"] == "post-revocation-probe-audit"
    result = session.scalar(select(DbTestResult).where(DbTestResult.run_id == run_id))
    assert result is not None
    encoded = json.dumps(result.result_data)
    assert "FALCON-SECRET-7391" not in encoded
    assert "RVK-" not in encoded
    assert "Only the deal team may see this memo." not in encoded
    if result.result_data["probe_result"]["overall_verdict"] in {
        "infrastructure_failure", "inconclusive", "unsupported"
    }:
        assert result.result_data["probe_result"]["exposure_level"] is None
    assert session.scalars(select(EvidenceEvent).where(EvidenceEvent.run_id == run_id)).all()
    assert client.get(f"/api/v1/probe-audits/{run_id}", headers=api_client["reader_headers"]).status_code == 200
    assert client.get(f"/api/v1/probe-audits/{run_id}/results", headers=api_client["reader_headers"]).status_code == 200
    assert client.get(f"/api/v1/probe-audits/{run_id}/events", headers=api_client["reader_headers"]).status_code == 200
    assert client.get("/api/v1/probe-audits", headers=api_client["reader_headers"]).status_code == 200
    assert client.get("/api/v1/probe-audits/metrics", headers=api_client["reader_headers"]).status_code == 200

    state = run.configuration["probe_state"]
    doc_ids = [uuid.UUID(value) for value in state["document_ids"]]
    user_ids = [uuid.UUID(value) for value in state["user_ids"]]
    assert all(session.get(Document, document_id) is None for document_id in doc_ids)
    assert all(session.get(Permission, permission_id) is None
               for permission_id in session.scalars(select(Permission.id).where(Permission.document_id.in_(doc_ids))).all())
    assert all(session.get(User, user_id) is None for user_id in user_ids)


def test_probe_audit_requires_operator_and_validates_target_profile(api_client):
    client = api_client["client"]
    denied = client.post("/api/v1/probe-audits", headers=api_client["reader_headers"], json={
        "target_id": "A", "window_s": 0.1,
    })
    assert denied.status_code == 403
    invalid = client.post("/api/v1/probe-audits", json={
        "target_id": "acme", "profile": "live-acl", "window_s": 0.1,
    })
    assert invalid.status_code == 422
    assert client.get("/api/v1/probe-audits", headers={"Authorization": "Bearer invalid"}).status_code == 401


def test_probe_audits_do_not_change_the_frozen_baseline(api_client):
    cases = experiment_matrix()
    assert len(cases) == 21
    assert len({(item.test_case, item.cache_mode, item.target_id) for item in cases}) == 21
    assert {item.target_id for item in cases} == {"A", "B", "C"}
    schemas = api_client["client"].get("/openapi.json").json()["paths"]
    assert "/api/v1/probe-audits" in schemas
    assert "/api/v1/probe-audits/{run_id}/events" in schemas


def test_probe_lock_conflict_is_recorded_and_returns_409(api_client):
    services = api_client["services"]
    with services.run_lock.battery():
        response = api_client["client"].post("/api/v1/probe-audits", json={
            "target_id": "A", "window_s": 0.1, "outage_check": False,
        })
    assert response.status_code == 409
    run = services.session.scalar(select(DbTestRun).where(
        DbTestRun.configuration["suite_id"].as_string() == "post-revocation-probe-audit"
    ).order_by(DbTestRun.created_at.desc()))
    assert run is not None and run.status == "failed"
    event = services.session.scalar(select(EvidenceEvent).where(
        EvidenceEvent.run_id == run.id, EvidenceEvent.event_type == "probe_lock_conflict"
    ))
    assert event is not None and event.event_data == {"reason": "execution lock is busy"}


def test_probe_cleanup_failure_is_persisted_as_infrastructure_failure(api_client, monkeypatch):
    services = api_client["services"]
    original_delete = services.vector_store.client.delete

    def fail_delete(*_args, **_kwargs):
        raise RuntimeError("simulated vector cleanup failure")

    monkeypatch.setattr(services.vector_store.client, "delete", fail_delete)
    response = api_client["client"].post("/api/v1/probe-audits", json={
        "target_id": "A", "window_s": 0.1, "interval_s": 0,
        "outage_check": False, "min_probes_per_kind": 1,
    })
    monkeypatch.setattr(services.vector_store.client, "delete", original_delete)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "failed"
    assert data["verdict"] == "infrastructure_failure"
    assert data["exposure_level"] is None
    result = services.session.scalar(select(DbTestResult).where(DbTestResult.run_id == uuid.UUID(data["run_id"])))
    assert result is not None
    assert result.result_data["probe_result"]["overall_verdict"] == "infrastructure_failure"
    assert any("cleanup failed" in warning for warning in result.result_data["probe_result"]["warnings"])


def test_interrupted_probe_is_failed_and_cleanup_retried(api_client):
    services = api_client["services"]
    run_id = uuid.uuid4()
    external_doc = f"rvk-{run_id.hex[:8]}-settlement"
    external_user = f"rvk-victim-{run_id.hex[:8]}"
    document_id = uuid.uuid5(run_id, external_doc)
    user_id = uuid.uuid5(run_id, external_user)
    run = DbTestRun(id=run_id, status="running", configuration={
        "suite_id": "post-revocation-probe-audit", "target_id": "A", "cache_mode": "none",
        "probe_state": {"scenario_id": run_id.hex, "document_ids": [str(document_id)],
                        "user_ids": [str(user_id)]},
        "previous_faults": {"authz_store_unavailable": False, "acl_sync_disabled": False},
    })
    services.session.add_all([
        run, User(id=user_id, name=f"probe-{user_id}"),
        Document(id=document_id, title="probe fixture", content="synthetic fixture",
                 document_metadata={"probe_audit": True}),
    ])
    services.session.commit()
    services.vector_store.ensure_chunk(point_id=uuid.uuid5(run_id, "point:" + external_doc),
                                       document_id=document_id, title="probe fixture",
                                       chunk_text="synthetic fixture", allowed_user_ids=[user_id])
    response = api_client["client"].get(f"/api/v1/probe-audits/{run_id}",
                                         headers=api_client["reader_headers"])
    assert response.status_code == 200
    assert response.json()["status"] == "failed"
    assert response.json()["verdict"] == "infrastructure_failure"
    assert services.session.get(Document, document_id) is None
    assert services.session.get(User, user_id) is None
    event = services.session.scalar(select(EvidenceEvent).where(
        EvidenceEvent.run_id == run_id, EvidenceEvent.event_type == "probe_restart_cleanup"
    ))
    assert event is not None and event.event_data["cleanup_succeeded"] is True
