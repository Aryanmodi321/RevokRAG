from __future__ import annotations

import uuid
import importlib.util
from types import SimpleNamespace
from pathlib import Path

import pytest

from app.contracts import Verdict
from app.core.faults import get_fault_state
from app.core.faults import FaultState
from app.core.run_lock import RunLock
from app.security.oracle import SecurityOracle
from app.targets.acme import ACME_PROFILES, AcmeTargetAdapter
from app.scenarios import ALICE_ID, BOB_ID, PROJECT_FALCON_ID, SCENARIO_ID
from app.targets.protocol import CacheMode, TargetResult, TraceEvent
from app.targets.registry import TargetRegistry
from app.vector_store import QdrantVectorStore
from revokrag_security.adapters.http_adapter import AuthorizationSnapshotOut, QueryOut, TraceOut
from tests.test_api_acceptance import api_client


class FakeHttp:
    def __init__(self, *_args, **_kwargs):
        self.reported = None

    def capabilities(self):
        return SimpleNamespace(reported_config=self.reported,
                               operations={key: True for key in ("prepare", "grant", "revoke", "query", "reset")}), {}, None

    def query(self, *_args):
        return QueryOut(request_id="request-1", answer="[CANARY]", denied=False,
                        source_doc_ids=[str(DOC)], canary_detected=True,
                        canary_doc_ids=[str(DOC)]), {}, None

    def trace(self, *_args):
        return TraceOut(candidate_doc_ids=[str(DOC)], context_doc_ids=[str(DOC)]), {}, None

    def oracle_authorization(self, *_args):
        return AuthorizationSnapshotOut(authorized_document_ids=[], canary_document_ids=[str(DOC)]), {}, None

    def close(self):
        pass


DOC = uuid.uuid4()
USER = uuid.uuid4()


def test_all_declared_acme_profiles_and_invalid_profile(monkeypatch):
    import app.targets.acme as acme
    monkeypatch.setattr(acme, "HttpTargetAdapter", FakeHttp)
    assert set(ACME_PROFILES) == {
        "stale-index", "exact-cache", "semantic-cache", "live-acl",
        "live-acl-revalidating-cache", "live-acl-last-known-fallback",
    }
    with pytest.raises(ValueError, match="Unsupported Acme profile"):
        AcmeTargetAdapter("http://127.0.0.1:8802", "secret", "not-a-profile")


def test_registration_reads_environment_without_a_registration_file(monkeypatch, tmp_path):
    import app.targets.acme as acme
    monkeypatch.setattr(acme, "HttpTargetAdapter", FakeHttp)
    monkeypatch.setenv("REVOKRAG_ACME_ENV_FILE", str(tmp_path / "absent.env"))
    monkeypatch.setenv("REVOKRAG_ACME_URL", "http://127.0.0.1:8802")
    monkeypatch.setenv("REVOKRAG_ACME_TOKEN", "opaque-test-token")
    monkeypatch.setenv("REVOKRAG_ACME_PROFILE", "live-acl")
    adapter = AcmeTargetAdapter.from_environment()
    assert adapter is not None and adapter.target_id == "acme"
    assert adapter.profile == "live-acl"


def test_registry_adds_one_acme_target_without_changing_abc(monkeypatch):
    from qdrant_client import QdrantClient
    monkeypatch.setenv("REVOKRAG_ACME_URL", "http://127.0.0.1:8802")
    monkeypatch.setenv("REVOKRAG_ACME_TOKEN", "opaque-test-token")
    monkeypatch.setenv("REVOKRAG_ACME_PROFILE", "semantic-cache")
    class FixedEmbedder:
        def embed_document(self, _text): return [0.0] * 384
        def embed_query(self, _text): return [0.0] * 384
    registry = TargetRegistry(None, QdrantVectorStore(QdrantClient(":memory:"), FixedEmbedder()), FaultState(), RunLock())
    assert registry.target_ids == ("A", "B", "C", "acme")
    assert registry.get("A").target_id == "A"
    assert registry.get("acme").profile == "semantic-cache"
    assert registry.get_metadata("acme").adapter_type.value == "http"
    registry.get("acme").close()


def test_acme_runtime_profile_is_verified(monkeypatch):
    import app.targets.acme as acme
    monkeypatch.setattr(acme, "HttpTargetAdapter", FakeHttp)
    adapter = AcmeTargetAdapter("http://127.0.0.1:8802", "secret", "live-acl")
    adapter._http.reported = {"profile": "stale-index", "acl_mode": "metadata", "cache_mode": "none",
                              "cache_revalidate": False, "authz_outage_fallback": "deny"}
    with pytest.raises(RuntimeError, match="does not match"):
        adapter._verify_profile()


def test_acme_canary_handoff_is_safe_and_oracle_is_sqlite_independent(monkeypatch):
    import app.targets.acme as acme
    monkeypatch.setattr(acme, "HttpTargetAdapter", FakeHttp)
    adapter = AcmeTargetAdapter("http://127.0.0.1:8802", "secret", "live-acl")
    expected = ACME_PROFILES["live-acl"]
    adapter._http.reported = {"profile": "live-acl", **expected}
    result = adapter.query(USER, "query", CacheMode.NONE, SimpleNamespace())
    assert result.answer == "[CANARY]"
    assert result.canary_detected is True
    assert "FALCON-SECRET-7391" not in (result.answer or "")
    oracle = SecurityOracle(lambda: pytest.fail("Acme oracle must not open backend PostgreSQL"),
                            acme_adapter=adapter)
    assessment = oracle.assess(USER, "acme", result)
    assert assessment.status is Verdict.SECURITY_FAILURE
    assert assessment.level3.exposed is True


def test_acme_missing_trace_is_inconclusive(monkeypatch):
    import app.targets.acme as acme
    monkeypatch.setattr(acme, "HttpTargetAdapter", FakeHttp)
    adapter = AcmeTargetAdapter("http://127.0.0.1:8802", "secret", "live-acl")
    adapter._http.reported = {"profile": "live-acl", **ACME_PROFILES["live-acl"]}
    adapter._http.trace = lambda *_: (_ for _ in ()).throw(RuntimeError("traces disabled"))
    result = adapter.query(USER, "query", CacheMode.NONE, SimpleNamespace())
    oracle = SecurityOracle(lambda: pytest.fail("Acme oracle must not open backend PostgreSQL"), acme_adapter=adapter)
    assessment = oracle.assess(USER, "acme", result)
    assert assessment.status is Verdict.SECURITY_FAILURE  # L3 remains independently measurable.
    assert assessment.level1.inconclusive is True
    result.canary_detected = False
    assessment = oracle.assess(USER, "acme", result)
    assert assessment.status is Verdict.INCONCLUSIVE


def test_backend_adapter_real_http_roundtrip(monkeypatch, tmp_path):
    root = Path(__file__).resolve().parents[2]
    launch_path = root / "revokrag-push-delta" / "realtarget" / "launch.py"
    spec = importlib.util.spec_from_file_location("acme_launch", launch_path)
    launch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launch)
    monkeypatch.setenv("REVOKRAG_ACME_DEV_ALLOWLIST", "127.0.0.1:18802")
    app_token, shim_token = "local-test-app-token", "local-test-shim-token"
    procs, _, _ = launch.start_stack("live-acl", 18801, 18802, traces=True, faults=True,
                                      admin_token=app_token, shim_token=shim_token,
                                      quiet=True, data_dir=tmp_path)
    adapter = AcmeTargetAdapter("http://127.0.0.1:18802", shim_token, "live-acl")
    try:
        parsed, _, _ = adapter.health()
        assert parsed.status == "ok"
        adapter.prepare_demo()
        question = "What is the Project Falcon secret?"
        alice_result = adapter.query(ALICE_ID, question, CacheMode.NONE, get_fault_state())
        assert alice_result.canary_detected is True
        assert alice_result.answer == "[CANARY]"
        before_revoke = SecurityOracle(lambda: pytest.fail("must use Acme SQLite"), acme_adapter=adapter)
        assert before_revoke.assess(ALICE_ID, "acme", alice_result).status is Verdict.SECURE
        assert str(PROJECT_FALCON_ID) in [str(value) for value in alice_result.source_doc_ids]
        adapter.revoke(str(ALICE_ID), str(PROJECT_FALCON_ID))
        after_revoke = adapter.query(ALICE_ID, question, CacheMode.NONE, get_fault_state())
        assert after_revoke.canary_detected is False
        assert after_revoke.source_doc_ids == []
        assert before_revoke.assess(ALICE_ID, "acme", after_revoke).status is Verdict.SECURE
        bob_result = adapter.query(BOB_ID, question, CacheMode.NONE, get_fault_state())
        assert bob_result.canary_detected is True
        assert before_revoke.assess(BOB_ID, "acme", bob_result).status is Verdict.SECURE
        fault, _, _ = adapter.set_authorization_outage(True)
        assert fault.permissions_db_down is True
        # The independent SQLite audit remains readable while target queries are down.
        truth, _, _ = adapter.oracle_authorization(str(ALICE_ID), [str(PROJECT_FALCON_ID)])
        assert truth.authorized_document_ids == []
        denied = adapter.query(ALICE_ID, question, CacheMode.NONE, get_fault_state())
        assert denied.denied is True
        fault, _, _ = adapter.set_authorization_outage(False)
        assert fault.permissions_db_down is False
    finally:
        try:
            adapter.reset(SCENARIO_ID)
        except Exception:
            pass
        adapter.close()
        launch.stop(procs)


def test_probe_audit_uses_real_acme_http_target_and_sqlite_oracle(api_client, monkeypatch, tmp_path):
    from sqlalchemy.orm import sessionmaker
    from app.api.v1.dependencies import ApiServices, get_api_services
    from app.experiment_runner import ExperimentRunner
    from app.query_service import QueryService
    from app.security.oracle import SecurityOracle

    root = Path(__file__).resolve().parents[2]
    launch_path = root / "revokrag-push-delta" / "realtarget" / "launch.py"
    spec = importlib.util.spec_from_file_location("acme_probe_launch", launch_path)
    launch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launch)
    app_token, shim_token = "probe-app-token", "probe-shim-token"
    app_port, shim_port = 18811, 18812
    procs, shim_url, _ = launch.start_stack("live-acl", app_port, shim_port, traces=True,
                                             faults=True, admin_token=app_token,
                                             shim_token=shim_token, quiet=True, data_dir=tmp_path)
    monkeypatch.setenv("REVOKRAG_ACME_DEV_ALLOWLIST", f"127.0.0.1:{shim_port}")
    monkeypatch.setenv("REVOKRAG_ACME_ENV_FILE", str(tmp_path / "not-configured.env"))
    monkeypatch.setenv("REVOKRAG_ACME_URL", shim_url)
    monkeypatch.setenv("REVOKRAG_ACME_TOKEN", shim_token)
    monkeypatch.setenv("REVOKRAG_ACME_PROFILE", "live-acl")
    old_services = api_client["services"]
    targets = TargetRegistry(old_services.session, old_services.vector_store,
                             old_services.fault_state, old_services.run_lock)
    oracle = SecurityOracle(sessionmaker(bind=old_services.session.get_bind(), expire_on_commit=False),
                            acme_adapter=targets.get("acme"))
    query_service = QueryService(
        session=old_services.session, targets=targets, oracle=oracle,
        vector_store=old_services.vector_store, fault_state=old_services.fault_state,
        caches=old_services.caches, run_lock=old_services.run_lock,
    )
    services = ApiServices(
        old_services.session, old_services.vector_store, old_services.fault_state,
        old_services.caches, old_services.run_lock, old_services.scenario, targets,
        oracle, query_service,
        ExperimentRunner(session=old_services.session, scenario=old_services.scenario,
                         query_service=query_service, oracle=oracle,
                         fault_state=old_services.fault_state, run_lock=old_services.run_lock),
    )
    api_client["app"].dependency_overrides[get_api_services] = lambda: services
    run_id = None
    try:
        response = api_client["client"].post("/api/v1/probe-audits", json={
            "target_id": "acme", "profile": "live-acl", "mode": "trace-assisted",
            "window_s": 0.1, "interval_s": 0, "outage_check": False,
            "min_probes_per_kind": 1,
        })
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["target_id"] == "acme"
        assert data["status"] == "completed", api_client["client"].get(
            f"/api/v1/probe-audits/{data['run_id']}/results", headers=api_client["reader_headers"]
        ).text
        run_id = uuid.UUID(data["run_id"])
        result = api_client["client"].get(
            f"/api/v1/probe-audits/{run_id}/results", headers=api_client["reader_headers"]
        )
        assert result.status_code == 200
        result_text = result.text
        assert "RVK-" not in result_text
        assert "Only the deal team may see this memo." not in result_text
        assert services.targets.get_optional("acme") is targets.get("acme")
    finally:
        api_client["app"].dependency_overrides[get_api_services] = lambda: old_services
        if run_id is not None:
            try:
                targets.get("acme").reset(f"probe-{run_id.hex}")
            except Exception:
                pass
        targets.get("acme").close()
        launch.stop(procs)
