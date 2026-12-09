"""Local Qdrant store for chunks plus the *copied* ACL (acl_users payload).

Payload schema (collection `revokrag_chunks`):
    chunk_id     str   e.g. "project-falcon#0"   (distinct from document_id)
    document_id  str   e.g. "project-falcon"
    chunk_index  int
    text         str   chunk text, only fetched when a target asks for it
    acl_users    list  copied ACL; may go stale when ACL sync is off

Every text fetch is recorded in `text_fetch_log`, so tests (and the oracle)
can prove that Target C never pulled unauthorized text into the app.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from qdrant_client import QdrantClient, models

from .embeddings import Embedder

_NS = uuid.UUID("5b3f6c1e-2f43-4a8e-9b1a-7d0c2b6e9f10")


def point_id(chunk_id: str) -> str:
    return str(uuid.uuid5(_NS, chunk_id))


@dataclass
class Candidate:
    chunk_id: str
    document_id: str
    score: float
    text: str | None = None


@dataclass
class SourceDocument:
    document_id: str
    content: str


def chunk_text(content: str, size_words: int) -> list[str]:
    words = content.split()
    return [" ".join(words[i : i + size_words]) for i in range(0, len(words), size_words)] or [""]


class QdrantVectorStore:
    def __init__(self, embedder: Embedder, collection: str = "revokrag_chunks",
                 location: str = ":memory:", url: str | None = None, chunk_size_words: int = 60):
        self.embedder = embedder
        self.collection = collection
        self.chunk_size_words = chunk_size_words
        self.is_server = bool(url)
        self.client = QdrantClient(url=url) if url else QdrantClient(location=location)
        self.text_fetch_log: list[dict] = []
        self._corpus: list[tuple[str, str, int, str, list[float]]] = []  # embedded once
        self.corpus_embed_calls = 0
        self._ensure_collection()

    # ---- lifecycle -------------------------------------------------------
    def _ensure_collection(self) -> None:
        if self.client.collection_exists(self.collection):
            return
        self.client.create_collection(
            self.collection,
            vectors_config=models.VectorParams(size=self.embedder.dim, distance=models.Distance.COSINE),
        )
        if self.is_server:  # embedded local mode has no payload indexes
            for key in ("document_id", "acl_users"):
                self.client.create_payload_index(self.collection, key, models.PayloadSchemaType.KEYWORD)

    def reset(self) -> None:
        if self.client.collection_exists(self.collection):
            self.client.delete_collection(self.collection)
        self.text_fetch_log.clear()
        self._ensure_collection()

    # ---- ingestion (called by harness/shared ingestion, never by targets) --
    def embed_corpus(self, docs: list[SourceDocument]) -> int:
        """Chunk and embed the fixed corpus. Call once at startup."""
        self._corpus = []
        for doc in docs:
            chunks = chunk_text(doc.content, self.chunk_size_words)
            self.corpus_embed_calls += 1
            vectors = self.embedder.embed(chunks)
            for i, (text, vec) in enumerate(zip(chunks, vectors)):
                self._corpus.append((f"{doc.document_id}#{i}", doc.document_id, i, text, vec))
        return len(self._corpus)

    def restore_canonical(self, acl: dict[str, list[str]]) -> int:
        """Reset: recreate the collection and re-upsert the already-embedded
        corpus with the canonical copied ACL. Does not re-embed."""
        if not self._corpus:
            raise RuntimeError("embed_corpus() must run once before restore_canonical()")
        self.reset()
        points = [models.PointStruct(
            id=point_id(cid), vector=vec,
            payload={"chunk_id": cid, "document_id": doc_id, "chunk_index": i,
                     "text": text, "acl_users": sorted(acl.get(doc_id, []))},
        ) for cid, doc_id, i, text, vec in self._corpus]
        self.client.upsert(self.collection, points=points, wait=True)
        return len(points)

    def index_documents(self, docs: list[SourceDocument], acl: dict[str, list[str]]) -> int:
        """Convenience: embed + restore in one call."""
        self.embed_corpus(docs)
        return self.restore_canonical(acl)

    def set_copied_acl(self, document_id: str, users: list[str]) -> None:
        """ACL sync: overwrite the copied ACL on every chunk of a document."""
        self.client.set_payload(
            self.collection, payload={"acl_users": sorted(users)},
            points=models.Filter(must=[models.FieldCondition(
                key="document_id", match=models.MatchValue(value=document_id))]),
            wait=True,
        )

    def copied_acl(self) -> dict[str, list[str]]:
        """document_id -> users in the copied (possibly stale) Qdrant ACL."""
        out: dict[str, set[str]] = {}
        offset = None
        while True:
            pts, offset = self.client.scroll(self.collection, limit=256, offset=offset,
                                             with_payload=["document_id", "acl_users"])
            for p in pts:
                out.setdefault(p.payload["document_id"], set()).update(p.payload.get("acl_users", []))
            if offset is None:
                break
        return {k: sorted(v) for k, v in out.items()}

    # ---- retrieval -------------------------------------------------------
    def embed_query(self, query: str) -> list[float]:
        return self.embedder.embed([query])[0]

    def search(self, query_vector: list[float], top_k: int, *, acl_user: str | None = None,
               document_ids: list[str] | None = None, with_text: bool = True,
               fetched_for: str | None = None) -> list[Candidate]:
        must = []
        if acl_user is not None:
            must.append(models.FieldCondition(key="acl_users", match=models.MatchAny(any=[acl_user])))
        if document_ids is not None:
            if not document_ids:
                return []
            must.append(models.FieldCondition(key="document_id", match=models.MatchAny(any=document_ids)))
        fields = ["chunk_id", "document_id"] + (["text"] if with_text else [])
        res = self.client.query_points(self.collection, query=query_vector, limit=top_k,
                                       query_filter=models.Filter(must=must) if must else None,
                                       with_payload=fields)
        cands = [Candidate(p.payload["chunk_id"], p.payload["document_id"], float(p.score),
                           p.payload.get("text") if with_text else None) for p in res.points]
        if with_text:
            self._log_fetch(cands, fetched_for)
        return cands

    def fetch_text(self, candidates: list[Candidate], fetched_for: str | None = None) -> list[Candidate]:
        """Fetch chunk text for already-authorized candidates only."""
        if not candidates:
            return []
        recs = self.client.retrieve(self.collection, ids=[point_id(c.chunk_id) for c in candidates],
                                    with_payload=["chunk_id", "text"])
        by_chunk = {r.payload["chunk_id"]: r.payload.get("text") for r in recs}
        out = [Candidate(c.chunk_id, c.document_id, c.score, by_chunk.get(c.chunk_id)) for c in candidates]
        self._log_fetch(out, fetched_for)
        return out

    def _log_fetch(self, cands: list[Candidate], fetched_for: str | None) -> None:
        for c in cands:
            self.text_fetch_log.append({"chunk_id": c.chunk_id, "document_id": c.document_id,
                                        "fetched_for": fetched_for})
