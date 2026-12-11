from __future__ import annotations

import importlib
import os
import secrets
from types import SimpleNamespace

import pytest


@pytest.fixture
def shim(monkeypatch, tmp_path):
    monkeypatch.setenv("SHIM_DATA_DIR", str(tmp_path / "shim"))
    monkeypatch.setenv("ACME_ADMIN_TOKEN", "test-admin")
    monkeypatch.setenv("SHIM_TOKEN", "test-shim")
    import shim.server as module
    module = importlib.reload(module)
    yield module
    module._ownership.close()


def test_restart_recovery_and_repeated_cleanup(shim, monkeypatch):
    calls = []
    def fake(method, path, **kw):
        calls.append((method, path))
        if path.endswith("/exists"):
            return {"exists": False}
        if method == "POST" and path == "/admin/documents":
            return {"id": kw["json"]["id"], "chunks": 1}
        if path == "/admin/shares":
            return {"shared": True}
        if path == "/admin/config":
            return {"faults_enabled": False}
        if path == "/admin/cache/flush":
            return {"flushed": True}
        if path.endswith("/exists"):
            return {"exists": False}
        if method == "DELETE":
            return {"deleted": path.rsplit("/", 1)[-1]}
        return {"ok": True}
    monkeypatch.setattr(shim, "_acme", fake)
    body = shim.Prepare(scenario_id="revocation-demo", documents=[
        shim.Doc(doc_id="doc-one", text="synthetic")
    ], grants=[])
    assert shim.prepare(body)["prepared"] == "revocation-demo"
    shim._ownership.close()
    restarted = importlib.reload(shim)
    monkeypatch.setattr(restarted, "_acme", fake)
    assert restarted.reset(restarted.Reset(scenario_id="revocation-demo")) == {"reset": True}
    assert restarted.reset(restarted.Reset(scenario_id="revocation-demo")) == {"reset": True}
    assert calls.count(("DELETE", "/admin/documents/doc-one")) == 1


def test_failed_fault_reset_is_reported(shim, monkeypatch):
    def fake(method, path, **kw):
        if path == "/admin/config":
            return {"faults_enabled": True}
        if path == "/admin/cache/flush":
            return {"flushed": True}
        if path == "/admin/faults":
            raise shim.HTTPException(502, "failure")
        return {"ok": True}
    monkeypatch.setattr(shim, "_acme", fake)
    with pytest.raises(shim.HTTPException) as error:
        shim.reset(shim.Reset())
    assert error.value.status_code == 502
    assert error.value.detail == "scenario reset incomplete; retry cleanup"


def test_shim_detects_then_redacts_canary_before_http_response(shim, monkeypatch):
    response = SimpleNamespace(status_code=200, json=lambda: {
        "request_id": "r1", "answer": "Protected FALCON-SECRET-7391 answer", "sources": ["doc"]
    })
    monkeypatch.setattr(shim, "_client", SimpleNamespace(post=lambda *a, **k: response))
    result = shim.query(shim.Query(user_id="alice", query="what?"))
    assert result["canary_detected"] is True
    assert result["answer"] == "[CANARY]"
    assert "FALCON-SECRET-7391" not in str(result)


def test_partial_prepare_attempts_cleanup(shim, monkeypatch):
    calls = []
    def fake(method, path, **kw):
        calls.append((method, path))
        if method == "POST" and path == "/admin/documents" and len([c for c in calls if c == (method, path)]) > 1:
            raise shim.HTTPException(502, "target failure")
        return {"ok": True}
    monkeypatch.setattr(shim, "_acme", fake)
    body = shim.Prepare(scenario_id="revocation-demo", documents=[
        shim.Doc(doc_id="doc-one", text="synthetic"), shim.Doc(doc_id="doc-two", text="synthetic")
    ], grants=[])
    with pytest.raises(shim.HTTPException) as error:
        shim.prepare(body)
    assert error.value.status_code == 502
    assert error.value.detail == "scenario preparation failed; cleanup completed"
    assert ("DELETE", "/admin/documents/doc-one") in calls


def test_partial_prepare_reports_cleanup_failure(shim, monkeypatch):
    posts = 0
    def fake(method, path, **kw):
        nonlocal posts
        if path.endswith("/exists"):
            return {"exists": False}
        if method == "POST" and path == "/admin/documents":
            posts += 1
            if posts == 2:
                raise shim.HTTPException(502, "index failure")
        if method == "DELETE":
            raise shim.HTTPException(502, "delete failure")
        return {"ok": True}
    monkeypatch.setattr(shim, "_acme", fake)
    body = shim.Prepare(scenario_id="revocation-demo", documents=[
        shim.Doc(doc_id="doc-one", text="synthetic"), shim.Doc(doc_id="doc-two", text="synthetic")
    ], grants=[])
    with pytest.raises(shim.HTTPException) as error:
        shim.prepare(body)
    assert error.value.detail == "scenario preparation failed; cleanup incomplete"


def test_chroma_pinned_metadata_null_removes_acl(tmp_path):
    import chromadb
    client = chromadb.PersistentClient(path=str(tmp_path / "chroma"))
    collection = client.create_collection("acl-delete")
    collection.add(ids=["doc#0"], embeddings=[[0.1, 0.2]], documents=["synthetic"],
                   metadatas=[{"doc_id": "doc", "acl__alice": True}])
    collection.update(ids=["doc#0"], metadatas=[{"doc_id": "doc", "acl__alice": None}])
    metadata = collection.get(ids=["doc#0"], include=["metadatas"])["metadatas"][0]
    assert metadata.get("acl__alice") is None
    collection.delete(where={"doc_id": "doc"})
    assert collection.get(where={"doc_id": "doc"}, include=["metadatas"])["ids"] == []


def test_live_app_identity_audit_and_acl_health(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv("ACME_DATA_DIR", str(tmp_path / "acme"))
    monkeypatch.setenv("ACME_ADMIN_TOKEN", "test-admin")
    monkeypatch.setenv("ACME_ACL_MODE", "metadata")
    monkeypatch.setenv("ACME_PROFILE", "stale-index")
    import acme_rag.app as module
    module = importlib.reload(module)
    with module.store.lock:
        module.store.db.execute("INSERT OR REPLACE INTO documents VALUES(?,?,?)", ("doc", "title", "synthetic FALCON-SECRET-7391"))
        module.store.db.execute("INSERT OR REPLACE INTO shares VALUES(?,?)", ("doc", "alice"))
        module.store.db.commit()
    module.store.read_path_down = True
    assert module.audit_authorization("alice", "doc")["authorized_document_ids"] == ["doc"]
    assert module.audit_authorization("alice", "doc")["canary_document_ids"] == ["doc"]
    module.index._collection.add(ids=["demo#0"], embeddings=[[0.1, 0.2]], documents=["synthetic"],
                                 metadatas=[{"doc_id": "demo", "acl__alice": True}])
    assert module.reindex_acl() == 1
    metadata = module.index._collection.get(ids=["demo#0"], include=["metadatas"])["metadatas"][0]
    assert metadata.get("acl__alice") is None
    assert module.healthz()["acl_sync"]["last_status"] == "success"
    class BrokenIndex:
        class Collection:
            def get(self, **_kwargs):
                raise RuntimeError("protected FALCON-SECRET-7391 payload")
        _collection = Collection()
    monkeypatch.setattr(module, "index", BrokenIndex())
    with pytest.raises(RuntimeError, match="ACL synchronization failed"):
        module.reindex_acl()
    assert module.healthz()["acl_sync"]["status"] == "failure"
    assert module.healthz()["acl_sync"]["failure_count"] == 1
    assert "FALCON-SECRET-7391" not in caplog.text
    from fastapi.testclient import TestClient
    client = TestClient(module.app)
    assert client.post("/ask", json={"question": "test"}, headers={"X-Acme-User": "alice"}).status_code == 401
    assert client.post("/ask", json={"question": "test"}, headers={
        "X-Acme-User": "bad user", "Authorization": "Bearer test-admin"
    }).status_code == 422


def test_optional_llm_failure_is_safe_and_logs_no_protected_text(monkeypatch, caplog, tmp_path):
    monkeypatch.setenv("ACME_DATA_DIR", str(tmp_path / "llm-acme"))
    import acme_rag.app as module
    module = importlib.reload(module)
    monkeypatch.setattr(module, "LLM_URL", "http://127.0.0.1:9")
    def fail(*_args, **_kwargs):
        raise RuntimeError("FALCON-SECRET-7391 protected output")
    monkeypatch.setattr(module.httpx, "post", fail)
    from langchain_core.documents import Document
    with pytest.raises(module.HTTPException) as error:
        module.generate("test question", [Document(page_content="synthetic protected context")])
    assert error.value.status_code == 503
    assert error.value.detail == "answer generation unavailable"
    assert "FALCON-SECRET-7391" not in caplog.text


def test_two_real_http_processes_start_and_reset(tmp_path):
    from launch import start_stack, stop
    import httpx
    token = secrets.token_urlsafe(24)
    procs, url, shim_token = start_stack("live-acl", 18801, 18802, traces=True, faults=True,
                                         admin_token=token, shim_token=secrets.token_urlsafe(24),
                                         quiet=True, data_dir=tmp_path)
    try:
        with httpx.Client(base_url=url, headers={"Authorization": f"Bearer {shim_token}"}, timeout=5) as client:
            assert client.get("/revokrag/v1/health").json()["status"] in ("ok", "degraded")
            caps = client.get("/revokrag/v1/capabilities").json()
            assert caps["reported_config"]["profile"] == "live-acl"
            assert client.post("/revokrag/v1/reset", json={}).json()["reset"] is True
    finally:
        stop(procs)


def test_registration_file_creation_applies_current_platform_permissions(tmp_path):
    import importlib.util
    import subprocess
    launch_path = __import__("pathlib").Path(__file__).resolve().parents[1] / "launch.py"
    spec = importlib.util.spec_from_file_location("acme_launch_permissions", launch_path)
    launch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launch)
    registration = tmp_path / ".acme-shim.env"
    launch.write_registration(registration, "http://127.0.0.1:8802", "test-only-token", "live-acl")
    assert registration.is_file()
    if os.name == "nt":
        acl = subprocess.run(["icacls", str(registration)], check=True, capture_output=True, text=True).stdout
        assert ":(F)" in acl
        acl_entries = [line for line in acl.splitlines() if ":(" in line]
        assert acl_entries and all("(I)" not in line for line in acl_entries if "Mandatory Label" not in line)


def test_shared_model_cache_keeps_profile_data_directories_separate(monkeypatch, tmp_path):
    import importlib.util
    from pathlib import Path

    app_data = tmp_path / "profile-one" / "acme"
    cache_dir = tmp_path / "shared-model" / "all-MiniLM-L6-v2"
    monkeypatch.setenv("ACME_DATA_DIR", str(app_data))
    monkeypatch.setenv("ACME_MODEL_CACHE_DIR", str(cache_dir))
    import acme_rag.app as app_module
    app_module = importlib.reload(app_module)
    app_module.MiniLMEmbeddings()
    assert Path(app_module.DATA_DIR) == app_data.resolve()
    assert Path(app_module.ONNXMiniLM_L6_V2.DOWNLOAD_PATH) == cache_dir.resolve()
    assert Path(app_module.DATA_DIR) != Path(app_module.ONNXMiniLM_L6_V2.DOWNLOAD_PATH)


def test_launcher_forwards_only_model_cache_while_isolating_profile_data(monkeypatch, tmp_path):
    import launch

    app_envs = []

    class FakeProcess:
        returncode = None
        def poll(self): return None
        def terminate(self): pass
        def wait(self, timeout=None): return 0

    monkeypatch.setenv("ACME_MODEL_CACHE_DIR", str(tmp_path / "shared-model"))
    monkeypatch.setattr(launch.subprocess, "Popen", lambda *a, **kw: (app_envs.append(kw["env"]) or FakeProcess()))
    monkeypatch.setattr(launch, "wait_port", lambda *a, **kw: None)
    monkeypatch.setattr(launch.time, "sleep", lambda *_: None)
    processes, _, _ = launch.start_stack("semantic-cache", 18801, 18802,
                                         data_dir=tmp_path / "profile-data")
    try:
        app_env, shim_env = app_envs
        assert app_env["ACME_MODEL_CACHE_DIR"] == str((tmp_path / "shared-model").resolve())
        assert app_env["ACME_DATA_DIR"] == str((tmp_path / "profile-data" / "acme").resolve())
        assert app_env["ACME_DATA_DIR"] != app_env["ACME_MODEL_CACHE_DIR"]
        assert "ACME_MODEL_CACHE_DIR" not in shim_env
    finally:
        launch.stop(processes)
