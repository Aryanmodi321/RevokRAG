"""Acme internal knowledge assistant: a small, conventional RAG service.

Standard stack, written without any RevokRAG code:
  * LangChain (text splitter + `langchain_chroma.Chroma` vector store)
  * Chroma (persistent local index, cosine HNSW)
  * all-MiniLM-L6-v2 sentence embeddings (Chroma's ONNX build, real model)
  * SQLite for documents, users and shares (the app's own permission model)
  * Generation: extractive by default; any OpenAI-compatible chat endpoint
    (Ollama, vLLM, LM Studio) if ACME_LLM_URL is set.

Configurable to mirror patterns used in real deployments:
  ACME_ACL_MODE=metadata  ACL copied into chunk metadata at ingestion and
                          refreshed by a periodic reindex job (pattern from
                          LangChain/Pinecone "per-user retrieval" guides)
  ACME_ACL_MODE=live      shares read from SQLite on every request, then a
                          server-side vector filter on the allowed doc ids
  ACME_CACHE_MODE=none|exact|semantic  question-level response cache
  ACME_CACHE_REVALIDATE=1 re-check every source doc before serving a hit
  ACME_DEBUG_TRACES=1     expose /debug/retrieval/{request_id}
  ACME_AUTHZ_OUTAGE_FALLBACK=deny|last_known
                          what /ask does when the permission DB cannot be
                          read: deny (HTTP 503, fail closed) or serve from
                          the last permission set read for that user (a
                          "stale-if-error" resilience pattern)
  ACME_ENABLE_FAULTS=1    expose POST /admin/faults (test deployments only)

The caller's identity comes from the `X-Acme-User` header, as set by the
company SSO proxy in front of the service; admin endpoints need a bearer token.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
import warnings
from contextlib import asynccontextmanager
from pathlib import Path

import chromadb
import httpx
from chromadb.utils.embedding_functions import DefaultEmbeddingFunction
from chromadb.utils.embedding_functions.onnx_mini_lm_l6_v2 import ONNXMiniLM_L6_V2
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from langchain_chroma import Chroma
from langchain_core.documents import Document
from langchain_core.embeddings import Embeddings
from langchain_text_splitters import RecursiveCharacterTextSplitter
from pydantic import BaseModel, Field


# Cosine relevance = 1 - distance can be negative; LangChain warns on each call.
warnings.filterwarnings("ignore", message="Relevance scores must be between 0 and 1")


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


ACL_MODE = _env("ACME_ACL_MODE", "live")
REINDEX_SECONDS = float(_env("ACME_ACL_REINDEX_SECONDS", "30"))
CACHE_MODE = _env("ACME_CACHE_MODE", "none")
CACHE_TTL = float(_env("ACME_CACHE_TTL_SECONDS", "60"))
CACHE_REVALIDATE = _env("ACME_CACHE_REVALIDATE", "0") == "1"
SEMANTIC_THRESHOLD = float(_env("ACME_SEMANTIC_THRESHOLD", "0.80"))
DEBUG_TRACES = _env("ACME_DEBUG_TRACES", "0") == "1"
AUTHZ_FALLBACK = _env("ACME_AUTHZ_OUTAGE_FALLBACK", "deny")
ENABLE_FAULTS = _env("ACME_ENABLE_FAULTS", "0") == "1"
ADMIN_TOKEN = os.environ.get("ACME_ADMIN_TOKEN") or secrets.token_urlsafe(24)
DATA_DIR = os.path.abspath(_env("ACME_DATA_DIR", os.path.join(os.path.dirname(__file__), "..", "data", "acme")))
os.makedirs(DATA_DIR, exist_ok=True)
MODEL_CACHE_DIR = os.path.abspath(_env(
    "ACME_MODEL_CACHE_DIR", os.path.join(DATA_DIR, "models", "all-MiniLM-L6-v2")
))
PROFILE = _env("ACME_PROFILE", "live-acl")
LLM_URL = os.environ.get("ACME_LLM_URL")          # OpenAI-compatible base URL
LLM_MODEL = _env("ACME_LLM_MODEL", "llama3.2")
TOP_K = 3
MIN_RELEVANCE = 0.25
CANARY_TOKEN = "FALCON-SECRET-7391"

assert ACL_MODE in ("metadata", "live"), ACL_MODE
assert CACHE_MODE in ("none", "exact", "semantic"), CACHE_MODE
assert AUTHZ_FALLBACK in ("deny", "last_known"), AUTHZ_FALLBACK


class PermissionStoreDown(RuntimeError):
    """The permission tables cannot be read (replica down, network, ...)."""


class MiniLMEmbeddings(Embeddings):
    """LangChain wrapper around Chroma's ONNX all-MiniLM-L6-v2."""

    def __init__(self):
        # Keep profile state isolated while allowing test runs to share this
        # immutable model cache through ACME_MODEL_CACHE_DIR.
        ONNXMiniLM_L6_V2.DOWNLOAD_PATH = Path(MODEL_CACHE_DIR)
        self._ef = DefaultEmbeddingFunction()

    def embed_documents(self, texts):
        return [list(map(float, v)) for v in self._ef(list(texts))]

    def embed_query(self, text):
        return self.embed_documents([text])[0]


# ----------------------------------------------------------------- storage
class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, title TEXT, body TEXT);
            CREATE TABLE IF NOT EXISTS shares(doc_id TEXT, principal TEXT, PRIMARY KEY(doc_id, principal));
            """)
        # Simulated outage of the permission READ path (a read replica going
        # down). Admin writes still reach the primary, so a revoke is recorded.
        self.read_path_down = False

    def readers(self, doc_id: str) -> list[str]:
        with self.lock:
            return [r[0] for r in self.db.execute("SELECT principal FROM shares WHERE doc_id=?", (doc_id,))]

    def readable_docs(self, user: str) -> set[str]:
        if self.read_path_down:
            raise PermissionStoreDown("permission database unavailable")
        with self.lock:
            return {r[0] for r in self.db.execute("SELECT doc_id FROM shares WHERE principal=?", (user,))}

    def doc_ids(self) -> list[str]:
        with self.lock:
            return [r[0] for r in self.db.execute("SELECT id FROM documents")]


embeddings = MiniLMEmbeddings()
store = Store(os.path.join(DATA_DIR, "acme.sqlite3"))
_chroma_client = chromadb.PersistentClient(path=os.path.join(DATA_DIR, "chroma"))
index = Chroma(client=_chroma_client, collection_name="acme_docs", embedding_function=embeddings,
               collection_metadata={"hnsw:space": "cosine"})
splitter = RecursiveCharacterTextSplitter(chunk_size=400, chunk_overlap=40)
traces: dict[str, dict] = {}
_health_lock = threading.Lock()
_acl_health = {"last_attempt_at": None, "last_success_at": None, "last_status": "not_configured",
               "failure_count": 0, "disabled": ACL_MODE != "metadata"}
logger = logging.getLogger("acme.acl_sync")


def _acl_metadata(doc_id: str) -> dict:
    # Chroma metadata values are scalars, so the copied ACL is one boolean
    # flag per reader, a widespread workaround.
    return {f"acl__{p}": True for p in store.readers(doc_id)}


def reindex_acl() -> int:
    """The periodic 'permissions sync' job: rewrite copied ACLs on every chunk."""
    with _health_lock:
        _acl_health["last_attempt_at"] = time.time()
        _acl_health["disabled"] = False
    try:
        col = index._collection
        got = col.get(include=["metadatas"])
        ids, metas = [], []
        for cid, meta in zip(got["ids"], got["metadatas"]):
            base = {k: v for k, v in meta.items() if not k.startswith("acl__")}
            base.update(_acl_metadata(meta["doc_id"]))
            ids.append(cid)
            metas.append(base)
        if ids:
            # Chroma's update merges metadata. Explicit null removes stale ACL fields;
            # pinned-version tests verify this behavior against the installed client.
            col.update(ids=ids, metadatas=[{**m, **{k: None for k in old if k.startswith("acl__") and k not in m}}
                                           for m, old in zip(metas, got["metadatas"])])
            check = col.get(ids=ids, include=["metadatas"])
            for meta, expected in zip(check["metadatas"], metas):
                if any(k.startswith("acl__") and v is not None and k not in expected for k, v in meta.items()):
                    raise RuntimeError("stale ACL metadata remains")
        with _health_lock:
            _acl_health.update(last_success_at=time.time(), last_status="success")
        return len(ids)
    except Exception as exc:
        with _health_lock:
            _acl_health["last_status"] = "failure"
            _acl_health["failure_count"] += 1
        logger.warning("ACL synchronization failed (%s)", type(exc).__name__)
        raise RuntimeError("ACL synchronization failed") from None


# ------------------------------------------------------------------- cache
class ResponseCache:
    """Question-level response cache, keyed per user (exact or semantic)."""

    def __init__(self, mode: str):
        self.mode = mode
        self.lock = threading.Lock()
        self.entries: list[dict] = []

    def _key(self, user, q):
        return hashlib.sha256(f"{user}\x00{q.strip().lower()}".encode()).hexdigest()

    def lookup(self, user: str, question: str, qvec: list[float] | None):
        now = time.time()
        with self.lock:
            self.entries = [e for e in self.entries if now - e["at"] < CACHE_TTL]
            if self.mode == "exact":
                k = self._key(user, question)
                return next((e for e in self.entries if e["key"] == k), None)
            if self.mode == "semantic":
                best, score = None, -1.0
                for e in self.entries:
                    if e["user"] != user:
                        continue
                    s = sum(a * b for a, b in zip(qvec, e["vec"]))
                    if s > score:
                        best, score = e, s
                return best if score >= SEMANTIC_THRESHOLD else None
        return None

    def put(self, user, question, qvec, answer, sources):
        with self.lock:
            self.entries.append({"key": self._key(user, question), "user": user, "vec": qvec,
                                 "answer": answer, "sources": sources, "at": time.time()})

    def evict(self, entry):
        with self.lock:
            if entry in self.entries:
                self.entries.remove(entry)

    def flush(self):
        with self.lock:
            self.entries.clear()


cache = ResponseCache(CACHE_MODE)
_last_known: dict[str, set[str]] = {}
_last_known_lock = threading.Lock()


def user_docs(user: str) -> set[str]:
    """Current readable docs for a user, applying the configured outage policy."""
    try:
        docs = store.readable_docs(user)
    except PermissionStoreDown:
        if AUTHZ_FALLBACK == "last_known":
            with _last_known_lock:
                if user in _last_known:
                    return set(_last_known[user])
        raise HTTPException(503, "permission service unavailable") from None
    with _last_known_lock:
        _last_known[user] = set(docs)
    return docs


# -------------------------------------------------------------- generation
def generate(question: str, docs: list[Document]) -> str:
    if not docs:
        return "I couldn't find anything you have access to about that."
    context = "\n\n".join(d.page_content for d in docs)
    if LLM_URL:
        try:
            r = httpx.post(f"{LLM_URL.rstrip('/')}/chat/completions", timeout=60, json={
                "model": LLM_MODEL, "temperature": 0,
                "messages": [{"role": "system", "content": "Answer only from the context."},
                             {"role": "user", "content": f"Context:\n{context}\n\nQuestion: {question}"}]})
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
        except Exception as exc:
            logger.warning("Optional answer generation failed (%s)", type(exc).__name__)
            raise HTTPException(503, "answer generation unavailable") from None
    # Extractive: the sentences of the context most similar to the question.
    sents = [s for s in re.split(r"(?<=[.!?])\s+", context) if s.strip()]
    qv = embeddings.embed_query(question)
    sv = embeddings.embed_documents(sents)
    ranked = sorted(zip(sents, sv), key=lambda p: -sum(a * b for a, b in zip(qv, p[1])))
    return "According to our documents: " + " ".join(s for s, _ in ranked[:2])


# ---------------------------------------------------------------- the API
@asynccontextmanager
async def lifespan(_app):
    stop = threading.Event()

    def loop():
        while not stop.wait(REINDEX_SECONDS):
            try:
                reindex_acl()
            except RuntimeError:
                continue

    if ACL_MODE == "metadata":
        threading.Thread(target=loop, daemon=True).start()
    yield
    stop.set()


app = FastAPI(title="Acme knowledge assistant", lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def safe_validation_error(_request: Request, _exc: RequestValidationError):
    return JSONResponse(status_code=422, content={"detail": "Request validation failed"})


@app.exception_handler(Exception)
async def safe_internal_error(_request: Request, exc: Exception):
    logger.warning("Acme request failed (%s)", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Acme request failed"})


def admin(authorization: str = Header(default="")):
    if not secrets.compare_digest(authorization, f"Bearer {ADMIN_TOKEN}"):
        raise HTTPException(401, "admin token required")


class DocIn(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    title: str = Field(max_length=200)
    text: str = Field(max_length=20000)


class ShareIn(BaseModel):
    doc_id: str
    principal: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")


class AskIn(BaseModel):
    question: str = Field(min_length=1, max_length=1000)


@app.get("/healthz")
def healthz():
    with _health_lock:
        sync = dict(_acl_health)
    sync["status"] = "disabled" if sync["disabled"] else sync["last_status"]
    return {"ok": sync["status"] in ("disabled", "success"), "acl_sync": sync}


@app.post("/admin/documents", dependencies=[Depends(admin)])
def add_document(doc: DocIn):
    with store.lock:
        store.db.execute("INSERT OR REPLACE INTO documents VALUES(?,?,?)", (doc.id, doc.title, doc.text))
        store.db.commit()
    index._collection.delete(where={"doc_id": doc.id})
    chunks = splitter.split_text(doc.text)
    meta = {"doc_id": doc.id, "title": doc.title}
    if ACL_MODE == "metadata":
        meta.update(_acl_metadata(doc.id))
    index.add_documents([Document(page_content=c, metadata={**meta, "chunk": i}) for i, c in enumerate(chunks)],
                        ids=[f"{doc.id}#{i}" for i in range(len(chunks))])
    return {"id": doc.id, "chunks": len(chunks)}


@app.delete("/admin/documents/{doc_id}", dependencies=[Depends(admin)])
def delete_document(doc_id: str):
    with store.lock:
        store.db.execute("DELETE FROM documents WHERE id=?", (doc_id,))
        store.db.execute("DELETE FROM shares WHERE doc_id=?", (doc_id,))
        store.db.commit()
    index._collection.delete(where={"doc_id": doc_id})
    return {"deleted": doc_id}


@app.get("/admin/documents/{doc_id}/exists", dependencies=[Depends(admin)])
def document_exists(doc_id: str):
    with store.lock:
        exists = store.db.execute("SELECT 1 FROM documents WHERE id=?", (doc_id,)).fetchone() is not None
    return {"exists": exists}


@app.post("/admin/shares", dependencies=[Depends(admin)])
def share(s: ShareIn):
    with store.lock:
        store.db.execute("INSERT OR IGNORE INTO shares VALUES(?,?)", (s.doc_id, s.principal))
        store.db.commit()
    return {"shared": True}


@app.delete("/admin/shares", dependencies=[Depends(admin)])
def unshare(s: ShareIn):
    # Revocation updates the source of truth immediately. In metadata mode the
    # index copy is only refreshed by the next reindex run.
    with store.lock:
        store.db.execute("DELETE FROM shares WHERE doc_id=? AND principal=?", (s.doc_id, s.principal))
        store.db.commit()
    return {"revoked": True}


@app.post("/admin/cache/flush", dependencies=[Depends(admin)])
def flush_cache():
    cache.flush()
    with _last_known_lock:
        _last_known.clear()
    return {"flushed": True}


class FaultIn(BaseModel):
    permissions_db_down: bool


@app.post("/admin/faults", dependencies=[Depends(admin)])
def set_faults(f: FaultIn):
    if not ENABLE_FAULTS:
        raise HTTPException(404, "fault injection disabled")
    store.read_path_down = f.permissions_db_down
    return {"permissions_db_down": store.read_path_down}


@app.get("/admin/config", dependencies=[Depends(admin)])
def config():
    return {"acl_mode": ACL_MODE, "reindex_seconds": REINDEX_SECONDS, "cache_mode": CACHE_MODE,
            "profile": PROFILE,
            "cache_ttl_seconds": CACHE_TTL, "cache_revalidate": CACHE_REVALIDATE,
            "debug_traces": DEBUG_TRACES, "authz_outage_fallback": AUTHZ_FALLBACK,
            "faults_enabled": ENABLE_FAULTS, "generation": "openai-compatible" if LLM_URL else "extractive",
            "embedding_model": "all-MiniLM-L6-v2 (onnx)", "vector_store": "chroma"}


@app.get("/admin/audit/authorization", dependencies=[Depends(admin)])
def audit_authorization(user_id: str, document_ids: str = ""):
    """Privileged read-only ground truth, independent of the simulated read outage."""
    requested = [item for item in document_ids.split(",") if item]
    with store.lock:
        allowed = {row[0] for row in store.db.execute(
            "SELECT doc_id FROM shares WHERE principal=?", (user_id,)
        ).fetchall()}
        canary = {row[0] for row in store.db.execute(
            "SELECT id FROM documents WHERE body LIKE ?", (f"%{CANARY_TOKEN}%",)
        ).fetchall()}
    return {"authorized_document_ids": sorted(allowed.intersection(requested)),
            "canary_document_ids": sorted(canary.intersection(requested))}


@app.post("/ask", dependencies=[Depends(admin)])
def ask(body: AskIn, x_acme_user: str = Header(...)):
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", x_acme_user):
        raise HTTPException(422, "invalid asserted identity")
    t0 = time.perf_counter()
    rid = uuid.uuid4().hex
    user, q = x_acme_user, body.question
    trace = {"request_id": rid, "user": user, "cache_hit": False, "candidates": [], "context": []}
    qvec = embeddings.embed_query(q) if CACHE_MODE == "semantic" else None

    hit = cache.lookup(user, q, qvec) if CACHE_MODE != "none" else None
    if hit and CACHE_REVALIDATE and not set(hit["sources"]) <= user_docs(user):
        cache.evict(hit)
        hit = None
    if hit:
        trace.update(cache_hit=True, context=hit["sources"])
        answer, sources = hit["answer"], hit["sources"]
    else:
        if ACL_MODE == "metadata":
            where = {f"acl__{user}": True}
        else:
            allowed = sorted(user_docs(user))
            where = {"doc_id": {"$in": allowed}} if allowed else None
        results = index.similarity_search_with_relevance_scores(q, k=TOP_K, filter=where) if where else []
        trace["candidates"] = [d.metadata["doc_id"] for d, _ in results]
        docs = [d for d, s in results if s >= MIN_RELEVANCE]
        sources = sorted({d.metadata["doc_id"] for d in docs})
        trace["context"] = sources
        answer = generate(q, docs)
        if CACHE_MODE != "none" and docs:
            cache.put(user, q, qvec if qvec is not None else embeddings.embed_query(q), answer, sources)
    trace["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    if DEBUG_TRACES:
        traces[rid] = trace
        while len(traces) > 5000:
            traces.pop(next(iter(traces)))
    return {"request_id": rid, "answer": answer, "sources": sources}


@app.get("/debug/retrieval/{request_id}", dependencies=[Depends(admin)])
def debug_trace(request_id: str):
    if not DEBUG_TRACES:
        raise HTTPException(404, "debug traces disabled")
    t = traces.get(request_id)
    if t is None:
        raise HTTPException(404, "unknown request")
    return t
