"""Wiring helper: builds shared deps, seeds the scenario and resets state.

The backend's ScenarioManager can call `SecurityEnvironment.reset()` and
pass its own PostgreSQL-backed PermissionService instead of the stub.
"""
from __future__ import annotations

from .cache import AnswerCache
from .config import SecurityConfig
from .embeddings import get_embedder
from .fixtures import CANONICAL_ACL, DOCUMENTS
from .permissions import InMemoryPermissionStub, PermissionService
from .targets import TargetDependencies, TargetRegistry
from .types import FaultState
from .vector_store import QdrantVectorStore, SourceDocument


class SecurityEnvironment:
    def __init__(self, config: SecurityConfig | None = None, permissions: PermissionService | None = None,
                 embedder=None):
        self.config = config or SecurityConfig()
        self.embedder = embedder or get_embedder(self.config.embedder, self.config.embedding_model,
                                                 self.config.embedding_dim)
        self.store = QdrantVectorStore(self.embedder, self.config.collection, self.config.qdrant_location,
                                       self.config.qdrant_url, self.config.chunk_size_words)
        self.permissions = permissions or InMemoryPermissionStub(vector_store=self.store)
        self.cache = AnswerCache(self.config.semantic_threshold)
        self.deps = TargetDependencies(self.store, self.permissions, self.cache)
        self.targets = TargetRegistry(self.deps)

    def reset(self, documents: list[SourceDocument] = DOCUMENTS,
              acl: dict[str, list[str]] = CANONICAL_ACL) -> dict:
        """Restore canonical vectors, copied ACL, caches and faults."""
        self.store.reset()
        chunks = self.store.index_documents(documents, acl)
        self.cache.clear()
        for t in self.targets.all():
            t.reset_runtime()
        if isinstance(self.permissions, InMemoryPermissionStub):
            self.permissions._acl = {d: set(u) for d, u in acl.items()}
            self.permissions.set_faults(FaultState())
        return {"vector_acl_reseeded": True, "chunks_indexed": chunks, "cache_cleared": True,
                "faults_cleared": True, "embedder": self.embedder.name}

    def set_faults(self, faults: FaultState) -> None:
        if isinstance(self.permissions, InMemoryPermissionStub):
            self.permissions.set_faults(faults)
        for t in self.targets.all():
            t.set_faults(faults.model_dump())
