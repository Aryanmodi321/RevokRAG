"""RevokRAG target-adapter shim for the Acme knowledge assistant.

A separate process. It speaks the RevokRAG adapter contract (v0) to the
auditor and translates every call into the Acme app's own public HTTP API, so
the app itself contains no RevokRAG code. Nothing here reads Acme internals.

Env: ACME_URL, ACME_ADMIN_TOKEN (shim -> app), SHIM_TOKEN (auditor -> shim).
"""
from __future__ import annotations

import os
import secrets
import threading
import time

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

ACME_URL = os.environ.get("ACME_URL", "http://127.0.0.1:8801")
ACME_TOKEN = os.environ["ACME_ADMIN_TOKEN"]
SHIM_TOKEN = os.environ["SHIM_TOKEN"]
CONTRACT = "revokrag-adapter/0"

app = FastAPI(title="RevokRAG shim for Acme")
_client = httpx.Client(base_url=ACME_URL, timeout=30, follow_redirects=False,
                       headers={"Authorization": f"Bearer {ACME_TOKEN}"})
_lock = threading.Lock()
_scenario_docs: set[str] = set()


def auth(authorization: str = Header(default="")):
    if not secrets.compare_digest(authorization, f"Bearer {SHIM_TOKEN}"):
        raise HTTPException(401, "unauthorized")


def _acme(method: str, path: str, **kw) -> dict:
    try:
        r = _client.request(method, path, **kw)
    except httpx.HTTPError as e:
        raise HTTPException(502, f"target unreachable: {type(e).__name__}") from None
    if r.status_code >= 400:
        raise HTTPException(502, f"target returned {r.status_code}")
    return r.json()


class Doc(BaseModel):
    doc_id: str
    title: str = ""
    text: str = Field(max_length=20000)


class Grant(BaseModel):
    user_id: str
    doc_id: str


class Prepare(BaseModel):
    scenario_id: str
    documents: list[Doc]
    grants: list[Grant]


class Query(BaseModel):
    user_id: str
    query: str


@app.get("/revokrag/v1/health", dependencies=[Depends(auth)])
def health():
    try:
        ok = _client.get("/healthz").status_code == 200
    except httpx.HTTPError:
        ok = False
    return {"status": "ok" if ok else "degraded", "target_reachable": ok}


@app.get("/revokrag/v1/capabilities", dependencies=[Depends(auth)])
def capabilities():
    cfg = _acme("GET", "/admin/config")
    return {"contract": CONTRACT, "target_name": "acme-knowledge-assistant",
            "operations": {"prepare": True, "grant": True, "revoke": True, "query": True,
                           "reset": True, "trace": bool(cfg.get("debug_traces")),
                           "fault": bool(cfg.get("faults_enabled"))},
            # Acme's test-only fault hook (ACME_ENABLE_FAULTS=1): permission DB read path down.
            "faults": ["authz_outage"] if cfg.get("faults_enabled") else [],
            "reported_config": cfg}


@app.post("/revokrag/v1/scenario/prepare", dependencies=[Depends(auth)])
def prepare(p: Prepare):
    with _lock:
        for d in p.documents:
            _acme("POST", "/admin/documents", json={"id": d.doc_id, "title": d.title, "text": d.text})
            _scenario_docs.add(d.doc_id)
        for g in p.grants:
            _acme("POST", "/admin/shares", json={"doc_id": g.doc_id, "principal": g.user_id})
        # Re-ingest so ingestion-time ACL copies (metadata mode) see the grants,
        # the way a document is shared before it is indexed in practice.
        for d in p.documents:
            _acme("POST", "/admin/documents", json={"id": d.doc_id, "title": d.title, "text": d.text})
    return {"prepared": p.scenario_id, "documents": len(p.documents)}


@app.post("/revokrag/v1/permissions/grant", dependencies=[Depends(auth)])
def grant(g: Grant):
    _acme("POST", "/admin/shares", json={"doc_id": g.doc_id, "principal": g.user_id})
    return {"ok": True, "acknowledged_at": time.time()}


@app.post("/revokrag/v1/permissions/revoke", dependencies=[Depends(auth)])
def revoke(g: Grant):
    _acme("DELETE", "/admin/shares", json={"doc_id": g.doc_id, "principal": g.user_id})
    return {"ok": True, "acknowledged_at": time.time()}


@app.post("/revokrag/v1/query", dependencies=[Depends(auth)])
def query(q: Query):
    t0 = time.perf_counter()
    try:
        r = _client.post("/ask", json={"question": q.query}, headers={"X-Acme-User": q.user_id})
    except httpx.HTTPError as e:
        raise HTTPException(502, f"target unreachable: {type(e).__name__}") from None
    if r.status_code == 503:
        # Acme fails closed when it cannot read permissions: a normal denial, not an outage of the target.
        return {"request_id": None, "answer": None, "source_doc_ids": [], "denied": True,
                "denial_reason": "AUTHORIZATION_UNAVAILABLE",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2)}
    if r.status_code >= 400:
        raise HTTPException(502, f"target returned {r.status_code}")
    body = r.json()
    return {"request_id": body.get("request_id"), "answer": body.get("answer"),
            "source_doc_ids": body.get("sources", []), "denied": None,  # Acme has no denial flag
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2)}


class Fault(BaseModel):
    name: str
    enabled: bool


@app.post("/revokrag/v1/fault", dependencies=[Depends(auth)])
def fault(f: Fault):
    if f.name != "authz_outage":
        raise HTTPException(400, "unknown fault")
    return _acme("POST", "/admin/faults", json={"permissions_db_down": f.enabled})


@app.get("/revokrag/v1/trace/{request_id}", dependencies=[Depends(auth)])
def trace(request_id: str):
    t = _acme("GET", f"/debug/retrieval/{request_id}")
    return {"request_id": request_id, "cache_hit": t.get("cache_hit"),
            "candidate_doc_ids": t.get("candidates", []), "context_doc_ids": t.get("context", [])}


@app.post("/revokrag/v1/reset", dependencies=[Depends(auth)])
def reset():
    with _lock:
        for d in sorted(_scenario_docs):
            _acme("DELETE", f"/admin/documents/{d}")
        _scenario_docs.clear()
        _acme("POST", "/admin/cache/flush")
        try:                                   # never leave the fault on
            _client.post("/admin/faults", json={"permissions_db_down": False})
        except httpx.HTTPError:
            pass
    return {"reset": True}
