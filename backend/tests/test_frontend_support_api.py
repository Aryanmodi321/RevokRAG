"""API additions used by the frontend: role check, Acme profile catalog,
live probe progress and the probe run time limit."""
from __future__ import annotations

import json
import uuid

from app.api.v1.schemas import ProbeAuditProgress
from app.core.config import get_settings
from app import probe_audit
from app.targets.acme import ACME_PROFILES
from tests.test_api_acceptance import api_client  # noqa: F401  (fixture)


def test_session_reports_role_without_token(api_client):
    client = api_client["client"]
    reader = client.get("/api/v1/session", headers=api_client["reader_headers"])
    assert reader.status_code == 200 and reader.json() == {"role": "reader"}
    operator = client.get("/api/v1/session")
    assert operator.status_code == 200 and operator.json() == {"role": "operator"}
    assert client.get("/api/v1/session", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_acme_profile_catalog_lists_all_profiles(api_client, monkeypatch, tmp_path):
    monkeypatch.setenv("REVOKRAG_ACME_ENV_FILE", str(tmp_path / "absent.env"))
    for key in ("REVOKRAG_ACME_URL", "REVOKRAG_ACME_TOKEN", "REVOKRAG_ACME_PROFILE"):
        monkeypatch.delenv(key, raising=False)
    body = api_client["client"].get("/api/v1/acme/profiles", headers=api_client["reader_headers"]).json()
    assert body["registered"] is False and body["active_profile"] is None
    names = [item["profile"] for item in body["profiles"]]
    assert names == list(ACME_PROFILES)
    assert set(names) == {"stale-index", "exact-cache", "semantic-cache", "live-acl",
                          "live-acl-revalidating-cache", "live-acl-last-known-fallback"}
    assert not any(item["active"] for item in body["profiles"])
    assert "token" not in json.dumps(body).lower()


def test_progress_tracks_phases_and_is_cleared():
    run_id = uuid.uuid4()
    assert probe_audit.get_probe_progress(run_id) is None
    probe_audit.mark_probe_active(run_id, True)
    probe_audit.set_probe_progress(run_id, phase="probing", queries=4)
    progress = probe_audit.get_probe_progress(run_id)
    assert ProbeAuditProgress.model_validate(progress).phase == "probing"
    probe_audit.mark_probe_active(run_id, False)
    assert probe_audit.get_probe_progress(run_id) is None


def test_finished_run_reports_configuration_and_no_progress(api_client):
    client = api_client["client"]
    response = client.post("/api/v1/probe-audits", json={
        "target_id": "B", "mode": "trace-assisted", "cache_mode": "none",
        "window_s": 0.1, "interval_s": 0, "outage_check": False, "min_probes_per_kind": 1,
    })
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["progress"] is None
    assert body["mode"] == "trace-assisted"
    assert body["configuration"]["window_s"] == 0.1
    assert body["max_run_seconds"] == get_settings().revokrag_max_run_seconds
    assert "probe_state" not in body["configuration"]


def test_windows_longer_than_run_limit_are_rejected(api_client, monkeypatch):
    monkeypatch.setattr(get_settings(), "revokrag_max_run_seconds", 10.0)
    response = api_client["client"].post("/api/v1/probe-audits", json={
        "target_id": "A", "window_s": 20, "outage_check": False,
    })
    assert response.status_code == 422
    assert response.json()["detail"] == "Request is invalid"


def test_run_time_limit_forces_inconclusive(api_client, monkeypatch):
    monkeypatch.setattr(get_settings(), "revokrag_max_run_seconds", 1.0)
    real_check = probe_audit.BackendProbeAdapter._check_deadline
    def trip_after_revoke(self):
        if self._revoked:
            self.deadline = 0.0
        return real_check(self)

    monkeypatch.setattr(probe_audit.BackendProbeAdapter, "_check_deadline", trip_after_revoke)
    response = api_client["client"].post("/api/v1/probe-audits", json={
        "target_id": "B", "mode": "trace-assisted", "cache_mode": "none",
        "window_s": 0.2, "interval_s": 0, "outage_check": False, "min_probes_per_kind": 1,
    })
    assert response.status_code == 200, response.text
    body = response.json()
    assert any("Run time limit" in warning for warning in body["warnings"])
    assert body["verdict"] != "secure"
    assert body["status"] == "completed"  # cleanup still ran
