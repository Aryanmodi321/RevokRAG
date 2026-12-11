"""RevokRAG target-adapter shim for the Acme knowledge assistant.

A separate process. It speaks the RevokRAG adapter contract (v0) to the
auditor and translates every call into the Acme app's own public HTTP API, so
the app itself contains no RevokRAG code. Nothing here reads Acme internals.

Env: ACME_URL, ACME_ADMIN_TOKEN (shim -> app), SHIM_TOKEN (auditor -> shim).
"""
from __future__ import annotations

import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

ACME_URL = os.environ.get("ACME_URL", "http://127.0.0.1:8801")
_acme_origin = urlsplit(ACME_URL)
if (_acme_origin.scheme != "http" or _acme_origin.hostname not in {"127.0.0.1", "localhost"}
        or _acme_origin.username or _acme_origin.password or _acme_origin.query or _acme_origin.fragment
        or _acme_origin.path not in ("", "/")):
    raise RuntimeError("shim target must be a loopback HTTP origin")
ACME_TOKEN = os.environ["ACME_ADMIN_TOKEN"]
SHIM_TOKEN = os.environ["SHIM_TOKEN"]
CONTRACT = "revokrag-adapter/0"

app = FastAPI(title="RevokRAG shim for Acme")


@app.exception_handler(RequestValidationError)
async def safe_validation_error(_request: Request, _exc: RequestValidationError):
    return JSONResponse(status_code=422, content={"detail": "Request validation failed"})


@app.exception_handler(Exception)
async def safe_internal_error(_request: Request, exc: Exception):
    # Exception messages may contain target data or credentials.
    import logging
    logging.getLogger("acme.shim").warning("Shim request failed (%s)", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Shim request failed"})
_client = httpx.Client(base_url=ACME_URL, timeout=30, follow_redirects=False,
                       headers={"Authorization": f"Bearer {ACME_TOKEN}"})
_lock = threading.Lock()
DATA_DIR = Path(os.environ.get("SHIM_DATA_DIR", Path(__file__).resolve().parents[1] / "data" / "shim"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
_ownership = sqlite3.connect(DATA_DIR / "ownership.sqlite3", check_same_thread=False)
_ownership.execute("CREATE TABLE IF NOT EXISTS scenario_documents (scenario_id TEXT NOT NULL, doc_id TEXT NOT NULL, PRIMARY KEY(scenario_id, doc_id), UNIQUE(doc_id))")
_ownership.commit()
_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def auth(authorization: str = Header(default="")):
    if not secrets.compare_digest(authorization, f"Bearer {SHIM_TOKEN}"):
        raise HTTPException(401, "unauthorized")


def _acme(method: str, path: str, **kw) -> dict:
    request_timeout = kw.pop("_request_timeout", None)
    try:
        timeout_kw = {"timeout": request_timeout} if request_timeout is not None else {}
        r = _client.request(method, path, **timeout_kw, **kw)
    except httpx.HTTPError as e:
        raise HTTPException(502, f"target unreachable: {type(e).__name__}") from None
    if r.status_code >= 400:
        raise HTTPException(502, f"target returned {r.status_code}")
    try:
        payload = r.json()
    except ValueError:
        raise HTTPException(502, "target returned an invalid response") from None
    if not isinstance(payload, dict):
        raise HTTPException(502, "target returned an invalid response")
    return payload


def _valid_id(value: str) -> bool:
    return bool(_ID_RE.fullmatch(value))


def _expect(payload: dict, key: str, expected, message: str) -> dict:
    if payload.get(key) != expected:
        raise HTTPException(502, message)
    return payload


class Doc(BaseModel):
    doc_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    title: str = ""
    text: str = Field(max_length=20000)


class Grant(BaseModel):
    user_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    doc_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")


class Prepare(BaseModel):
    scenario_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    documents: list[Doc]
    grants: list[Grant]


class Query(BaseModel):
    user_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    query: str = Field(min_length=1, max_length=2000)


class Fault(BaseModel):
    name: str
    enabled: bool


class Reset(BaseModel):
    scenario_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:-]{1,128}$")


class OracleRequest(BaseModel):
    user_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    document_ids: list[str] = Field(max_length=256)


@app.get("/revokrag/v1/health", dependencies=[Depends(auth)])
def health():
    try:
        response = _client.get("/healthz")
        ok = response.status_code == 200
        target_health = response.json() if ok else {}
    except httpx.HTTPError:
        ok = False
        target_health = {}
    return {"status": "ok" if ok and target_health.get("ok") else "degraded",
            "target_reachable": ok, "acl_sync": target_health.get("acl_sync")}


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


@app.post("/revokrag/v1/oracle/authorization", dependencies=[Depends(auth)])
def oracle_authorization(request: OracleRequest):
    if any(not _valid_id(v) for v in request.document_ids):
        raise HTTPException(422, "invalid audit identifier")
    return _acme("GET", "/admin/audit/authorization", params={"user_id": request.user_id,
                  "document_ids": ",".join(request.document_ids)})


@app.post("/revokrag/v1/scenario/prepare", dependencies=[Depends(auth)])
def prepare(p: Prepare):
    if not _valid_id(p.scenario_id):
        raise HTTPException(422, "invalid scenario identifier")
    with _lock:
        try:
            for d in p.documents:
                if not _valid_id(d.doc_id):
                    raise HTTPException(422, "invalid document identifier")
                try:
                    owner = _ownership.execute("SELECT scenario_id FROM scenario_documents WHERE doc_id=?", (d.doc_id,)).fetchone()
                    if owner and owner[0] != p.scenario_id:
                        raise HTTPException(409, "document belongs to another managed scenario")
                    if not owner and _acme("GET", f"/admin/documents/{d.doc_id}/exists").get("exists"):
                        raise HTTPException(409, "document is not owned by this managed scenario")
                    _ownership.execute("INSERT OR IGNORE INTO scenario_documents VALUES(?,?)", (p.scenario_id, d.doc_id))
                    _ownership.commit()
                except sqlite3.IntegrityError:
                    raise HTTPException(409, "document belongs to another managed scenario") from None
                _expect(_acme("POST", "/admin/documents", _request_timeout=480.0,
                              json={"id": d.doc_id, "title": d.title, "text": d.text}),
                        "id", d.doc_id, "document setup was not acknowledged")
            for g in p.grants:
                _expect(_acme("POST", "/admin/shares", json={"doc_id": g.doc_id, "principal": g.user_id}),
                        "shared", True, "permission grant was not acknowledged")
            # Re-ingest so metadata-mode ACL copies include grants.
            for d in p.documents:
                _expect(_acme("POST", "/admin/documents", _request_timeout=480.0,
                              json={"id": d.doc_id, "title": d.title, "text": d.text}),
                        "id", d.doc_id, "document indexing was not acknowledged")
        except Exception as exc:
            cleanup_ok = True
            owned = [row[0] for row in _ownership.execute(
                "SELECT doc_id FROM scenario_documents WHERE scenario_id=? ORDER BY doc_id DESC", (p.scenario_id,)
            ).fetchall()]
            for doc_id in owned:
                try:
                    _acme("DELETE", f"/admin/documents/{doc_id}")
                    _ownership.execute("DELETE FROM scenario_documents WHERE scenario_id=? AND doc_id=?", (p.scenario_id, doc_id))
                except Exception:
                    cleanup_ok = False
            _ownership.commit()
            if isinstance(exc, HTTPException) and exc.status_code in (409, 422):
                raise exc
            detail = "scenario preparation failed; cleanup completed" if cleanup_ok else "scenario preparation failed; cleanup incomplete"
            raise HTTPException(502, detail) from None
    return {"prepared": p.scenario_id, "documents": len(p.documents)}


@app.post("/revokrag/v1/permissions/grant", dependencies=[Depends(auth)])
def grant(g: Grant):
    _expect(_acme("POST", "/admin/shares", json={"doc_id": g.doc_id, "principal": g.user_id}),
            "shared", True, "permission grant was not acknowledged")
    return {"ok": True, "acknowledged_at": time.time()}


@app.post("/revokrag/v1/permissions/revoke", dependencies=[Depends(auth)])
def revoke(g: Grant):
    _expect(_acme("DELETE", "/admin/shares", json={"doc_id": g.doc_id, "principal": g.user_id}),
            "revoked", True, "permission revoke was not acknowledged")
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
        try:
            detail = r.json().get("detail")
        except ValueError:
            detail = None
        if detail == "permission service unavailable":
            return {"request_id": None, "answer": None, "source_doc_ids": [], "denied": True,
                    "denial_reason": "AUTHORIZATION_UNAVAILABLE",
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 2)}
        raise HTTPException(502, "target query failed") from None
    if r.status_code >= 400:
        raise HTTPException(502, f"target returned {r.status_code}")
    body = r.json()
    answer = body.get("answer") or ""
    # Probe scenarios use a fresh RVK token per run. Detect it transiently in
    # the shim (which sits on the trusted app boundary) before returning only
    # a Boolean and the safe marker to the backend.
    canary_detected = ("FALCON-SECRET-7391" in answer
                       or re.search(r"RVK-[A-F0-9]{8}-[A-F0-9]{8}", answer) is not None)
    safe_answer = "[CANARY]" if canary_detected else answer
    return {"request_id": body.get("request_id"), "answer": safe_answer,
            "source_doc_ids": body.get("sources", []), "denied": None,
            "canary_detected": canary_detected,
            "canary_doc_ids": body.get("sources", []) if canary_detected else [],
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2)}


@app.post("/revokrag/v1/fault", dependencies=[Depends(auth)])
def fault(f: Fault):
    if f.name != "authz_outage":
        raise HTTPException(400, "unknown fault")
    return _expect(_acme("POST", "/admin/faults", json={"permissions_db_down": f.enabled}),
                   "permissions_db_down", f.enabled, "fault update was not acknowledged")


@app.get("/revokrag/v1/trace/{request_id}", dependencies=[Depends(auth)])
def trace(request_id: str):
    t = _acme("GET", f"/debug/retrieval/{request_id}")
    return {"request_id": request_id, "cache_hit": t.get("cache_hit"),
            "candidate_doc_ids": t.get("candidates", []), "context_doc_ids": t.get("context", [])}


@app.post("/revokrag/v1/reset", dependencies=[Depends(auth)])
def reset(body: Reset = Reset()):
    with _lock:
        if body.scenario_id:
            rows = _ownership.execute("SELECT doc_id FROM scenario_documents WHERE scenario_id=? ORDER BY doc_id", (body.scenario_id,)).fetchall()
        else:
            rows = _ownership.execute("SELECT doc_id FROM scenario_documents ORDER BY doc_id").fetchall()
        try:
            for (doc_id,) in rows:
                _expect(_acme("DELETE", f"/admin/documents/{doc_id}"), "deleted", doc_id,
                        "document cleanup was not acknowledged")
                _ownership.execute("DELETE FROM scenario_documents WHERE doc_id=?", (doc_id,))
                _ownership.commit()
            flushed = _acme("POST", "/admin/cache/flush")
            if not flushed.get("flushed"):
                raise RuntimeError("cache reset was not acknowledged")
            cfg = _acme("GET", "/admin/config")
            if cfg.get("faults_enabled"):
                state = _acme("POST", "/admin/faults", json={"permissions_db_down": False})
                if state.get("permissions_db_down") is not False:
                    raise RuntimeError("fault reset was not acknowledged")
        except Exception:
            raise HTTPException(502, "scenario reset incomplete; retry cleanup") from None
    return {"reset": True}
