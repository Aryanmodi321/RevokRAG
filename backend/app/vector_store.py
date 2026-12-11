"""Local Qdrant storage and cached BAAI/bge-small-en embeddings."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Protocol, Sequence
import uuid

from qdrant_client import QdrantClient, models

COLLECTION_NAME = "revokrag_chunks"
VECTOR_SIZE = 384
EMBEDDING_MODEL = "BAAI/bge-small-en"


class Embedder(Protocol):
    def embed_document(self, text: str) -> list[float]: ...

    def embed_query(self, text: str) -> list[float]: ...


class FastEmbedder:
    """Lazy FastEmbed wrapper; the model is loaded once per process."""

    def __init__(self, cache_dir: Path | None = None) -> None:
        backend_dir = Path(__file__).resolve().parents[1]
        self._cache_dir = cache_dir or backend_dir / "data" / "fastembed-cache"
        self._model = None

    def _get_model(self):
        if self._model is None:
            from fastembed import TextEmbedding

            self._cache_dir.mkdir(parents=True, exist_ok=True)
            self._model = TextEmbedding(model_name=EMBEDDING_MODEL, cache_dir=str(self._cache_dir))
        return self._model

    def embed_document(self, text: str) -> list[float]:
        vector = next(iter(self._get_model().embed([text])))
        return vector.tolist()

    def embed_query(self, text: str) -> list[float]:
        vector = next(iter(self._get_model().query_embed([text])))
        return vector.tolist()


@dataclass(frozen=True)
class VectorCandidate:
    point_id: str
    document_id: uuid.UUID
    title: str
    score: float
    acl_user_ids: frozenset[str] | None = None


class QdrantVectorStore:
    """Qdrant operations expose metadata separately from protected chunk text."""

    def __init__(
        self,
        client: QdrantClient,
        embedder: Embedder,
        collection_name: str = COLLECTION_NAME,
    ) -> None:
        self.client = client
        self.embedder = embedder
        self.collection_name = collection_name

    def ensure_collection(self) -> None:
        if not self.client.collection_exists(self.collection_name):
            self.client.create_collection(
                collection_name=self.collection_name,
                vectors_config=models.VectorParams(size=VECTOR_SIZE, distance=models.Distance.COSINE),
            )

    def ensure_chunk(
        self,
        *,
        point_id: uuid.UUID,
        document_id: uuid.UUID,
        title: str,
        chunk_text: str,
        allowed_user_ids: Sequence[uuid.UUID],
    ) -> None:
        """Insert once; later seed/reset operations only refresh payload ACLs."""
        self.ensure_collection()
        existing = self.client.retrieve(
            collection_name=self.collection_name,
            ids=[point_id],
            with_payload=["document_id"],
            with_vectors=False,
        )
        payload = {
            "document_id": str(document_id),
            "title": title,
            "allowed_user_ids": [str(user_id) for user_id in allowed_user_ids],
            "chunk_text": chunk_text,
        }
        if existing:
            self.client.set_payload(
                collection_name=self.collection_name,
                payload=payload,
                points=[point_id],
            )
            return
        vector = self.embedder.embed_document(chunk_text)
        if len(vector) != VECTOR_SIZE:
            raise ValueError(f"Embedder returned {len(vector)} values; expected {VECTOR_SIZE}")
        self.client.upsert(
            collection_name=self.collection_name,
            points=[models.PointStruct(id=point_id, vector=vector, payload=payload)],
            wait=True,
        )

    def search_candidates(
        self,
        query: str,
        *,
        allowed_document_ids: Sequence[uuid.UUID] | None = None,
        include_acl: bool = False,
        limit: int = 10,
    ) -> list[VectorCandidate]:
        """Search IDs/metadata only; content is fetched through a separate method."""
        vector = self.embedder.embed_query(query)
        return self.search_candidates_by_vector(
            vector,
            allowed_document_ids=allowed_document_ids,
            include_acl=include_acl,
            limit=limit,
        )

    def search_candidates_by_vector(
        self,
        vector: Sequence[float],
        *,
        allowed_document_ids: Sequence[uuid.UUID] | None = None,
        include_acl: bool = False,
        limit: int = 10,
    ) -> list[VectorCandidate]:
        """Search metadata using an embedding already computed by a target."""
        self.ensure_collection()
        if allowed_document_ids is not None and not allowed_document_ids:
            return []
        query_filter = None
        if allowed_document_ids is not None:
            query_filter = models.Filter(
                should=[
                    models.FieldCondition(
                        key="document_id", match=models.MatchValue(value=str(document_id))
                    )
                    for document_id in allowed_document_ids
                ]
            )
        fields = ["document_id", "title"]
        if include_acl:
            fields.append("allowed_user_ids")
        response = self.client.query_points(
            collection_name=self.collection_name,
            query=vector,
            query_filter=query_filter,
            limit=limit,
            with_payload=fields,
            with_vectors=False,
        )
        candidates = []
        for point in response.points:
            payload = point.payload or {}
            raw_document_id = payload.get("document_id")
            if raw_document_id is None:
                continue
            acl = payload.get("allowed_user_ids") if include_acl else None
            candidates.append(
                VectorCandidate(
                    point_id=str(point.id),
                    document_id=uuid.UUID(str(raw_document_id)),
                    title=str(payload.get("title", "")),
                    score=float(point.score),
                    acl_user_ids=frozenset(str(user_id) for user_id in acl) if acl is not None else None,
                )
            )
        return candidates

    def fetch_chunk_text(self, point_id: str) -> str | None:
        """Fetch protected text by point ID after the caller authorizes its document."""
        records = self.client.retrieve(
            collection_name=self.collection_name,
            ids=[point_id],
            with_payload=["chunk_text"],
            with_vectors=False,
        )
        if not records:
            return None
        return (records[0].payload or {}).get("chunk_text")

    def sync_acl(self, document_id: uuid.UUID, allowed_user_ids: Sequence[uuid.UUID]) -> None:
        """Update copied vector ACLs for every chunk belonging to a document."""
        self.ensure_collection()
        self.client.set_payload(
            collection_name=self.collection_name,
            payload={"allowed_user_ids": [str(user_id) for user_id in allowed_user_ids]},
            points=models.FilterSelector(
                filter=models.Filter(
                    must=[
                        models.FieldCondition(
                            key="document_id", match=models.MatchValue(value=str(document_id))
                        )
                    ]
                )
            ),
            wait=True,
        )

    def acl_user_ids(self, document_id: uuid.UUID) -> list[str]:
        self.ensure_collection()
        records, _ = self.client.scroll(
            collection_name=self.collection_name,
            scroll_filter=models.Filter(
                must=[
                    models.FieldCondition(
                        key="document_id", match=models.MatchValue(value=str(document_id))
                    )
                ]
            ),
            limit=1,
            with_payload=["allowed_user_ids"],
            with_vectors=False,
        )
        if not records:
            return []
        return list((records[0].payload or {}).get("allowed_user_ids", []))


@lru_cache(maxsize=1)
def get_local_vector_store() -> QdrantVectorStore:
    """Return the process-local Qdrant store rooted inside backend/data."""
    backend_dir = Path(__file__).resolve().parents[1]
    qdrant_path = backend_dir / "data" / "qdrant"
    qdrant_path.mkdir(parents=True, exist_ok=True)
    return QdrantVectorStore(
        QdrantClient(path=str(qdrant_path)),
        FastEmbedder(backend_dir / "data" / "fastembed-cache"),
    )
