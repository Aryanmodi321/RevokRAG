"""Probe audits carry an expectation, a diagnosis label and coverage; an
unreachable Acme is stored as infrastructure_failure, never secure."""

from __future__ import annotations

import socket
import uuid

import pytest
from sqlalchemy import select

from app.models import TestResult as DbTestResult, TestRun as DbTestRun
from app.probe_audit import ACME_EXPECTATIONS, default_probe_expectation
from app.targets.acme import ACME_PROFILES
from tests.test_api_acceptance import api_client


def test_default_expectations_cover_every_acme_profile_and_leave_unknowns_unset():
    assert set(ACME_EXPECTATIONS) == set(ACME_PROFILES)
    assert default_probe_expectation("acme", "stale-index", None) == ("security_failure", "non_cache")
    assert default_probe_expectation("acme", "live-acl", None) == ("secure", None)
    assert default_probe_expectation("A", None, "none") == ("security_failure", "non_cache")
    assert default_probe_expectation("B", None, "revalidating") == ("secure", None)
    # Not established, so not guessed.
    assert default_probe_expectation("B", None, "exact") == (None, None)
    assert default_probe_expectation("acme", "unknown", None) == (None, None)


@pytest.mark.parametrize("target_id,expected", [("A", "security_failure"), ("B", "secure")])
def test_probe_audit_sets_expectation_and_contract_fields(api_client, target_id, expected):
    client = api_client["client"]
    response = client.post("/api/v1/probe-audits", json={
        "target_id": target_id, "mode": "trace-assisted", "cache_mode": "none",
        "window_s": 1.0, "interval_s": 0, "outage_check": False, "min_probes_per_kind": 2,
    })
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["expected"] == expected
    assert data["configuration"]["expected"] == expected
    assert data["verdict"] == expected
    assert data["matched_expectation"] is True
    row = api_client["session"].scalar(
        select(DbTestResult).where(DbTestResult.run_id == uuid.UUID(data["run_id"])))
    contract = row.result_data["contract"]
    assert contract["matched_expectation"] is True
    assert "diagnosis_confidence_label" in contract
    assert contract["diagnosis_confidence"] is None  # a label, not a calibrated probability
    assert contract["capability_coverage"]["operation:query"] is True
    assert contract["capability_coverage"]["fault:authz_outage"] is True


def test_explicit_expectation_overrides_default(api_client):
    response = api_client["client"].post("/api/v1/probe-audits", json={
        "target_id": "B", "cache_mode": "none", "window_s": 0.5, "interval_s": 0,
        "outage_check": False, "min_probes_per_kind": 1, "expected": "security_failure",
    })
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["expected"] == "security_failure"
    if data["verdict"] == "secure":
        assert data["matched_expectation"] is False


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def unreachable_acme(monkeypatch, tmp_path):
    port = _closed_port()
    monkeypatch.setenv("REVOKRAG_ACME_ENV_FILE", str(tmp_path / "missing.env"))
    monkeypatch.setenv("REVOKRAG_ACME_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("REVOKRAG_ACME_TOKEN", "unreachable-test-token")
    monkeypatch.setenv("REVOKRAG_ACME_PROFILE", "live-acl")
    monkeypatch.setenv("REVOKRAG_ACME_DEV_ALLOWLIST", f"127.0.0.1:{port}")
    return port


def test_unreachable_acme_is_stored_as_infrastructure_failure(unreachable_acme, api_client):
    services = api_client["services"]
    assert "acme" in services.targets.target_ids
    response = api_client["client"].post("/api/v1/probe-audits", json={
        "target_id": "acme", "profile": "live-acl", "window_s": 0.5, "interval_s": 0,
        "outage_check": False, "min_probes_per_kind": 1,
    })
    assert response.status_code == 200, response.text
    assert response.json()["verdict"] == "infrastructure_failure"
    assert "unreachable-test-token" not in response.text
    run = services.session.scalar(select(DbTestRun).where(
        DbTestRun.configuration["suite_id"].as_string() == "post-revocation-probe-audit"
    ).order_by(DbTestRun.created_at.desc()))
    assert run is not None
    detail = api_client["client"].get(f"/api/v1/probe-audits/{run.id}",
                                      headers=api_client["reader_headers"])
    assert detail.status_code == 200
    body = detail.json()
    assert body["verdict"] == "infrastructure_failure"
    assert body["exposure_level"] is None
    assert "unreachable-test-token" not in detail.text
    row = services.session.scalar(select(DbTestResult).where(DbTestResult.run_id == run.id))
    assert row is not None
    assert row.result_data["contract"]["verdict"] == "infrastructure_failure"
    assert row.result_data["probe_result"]["secure"] is False
