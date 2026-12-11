"""Wiring helper: builds the shared dependencies, seeds and resets the scenario.

One `FaultState` instance is created here and injected into the permission
store/service and every target. The harness mutates it in place
(`env.faults.acl_sync_disabled = True`); nobody holds a copy.

The backend replaces the in-memory store/service/ground-truth reader with
PostgreSQL-backed ones that honour the same protocols.
"""
from __future__ import annotations

from typing import Callable

from .cache import AnswerCache
from .canary import CanaryInspector
from .config import SecurityConfig
from .embeddings import get_embedder
from .fixtures import CANARIES, CANONICAL_ACL, DOCUMENTS
from .oracle import SecurityOracle
from .permissions import PermissionBackend, in_memory_backend
from .targets import TargetDependencies, TargetRegistry
from .types import FaultState
from .vector_store import QdrantVectorStore


class SecurityEnvironment:
    """`faults`: pass the backend's shared FaultState instance to use it here.
    `permission_backend`: factory `(faults, vector_store) -> PermissionBackend`
    (default in-memory; `permissions_sql` for SQLite/PostgreSQL, or the
    backend's own PostgreSQL manager)."""

    def __init__(self, config: SecurityConfig | None = None, embedder=None, *,
                 faults: FaultState | None = None,
                 permission_backend: Callable[[FaultState, QdrantVectorStore], PermissionBackend] | None = None):
        self.config = config or SecurityConfig()
        self.embedder = embedder or get_embedder(self.config.embedder, self.config.embedding_model,
                                                 self.config.embedding_dim)
        self.faults = faults if faults is not None else FaultState()  # THE shared instance
        self.store = QdrantVectorStore(self.embedder, self.config.collection, self.config.qdrant_location,
                                       self.config.qdrant_url, self.config.chunk_size_words)
        backend = (permission_backend or in_memory_backend)(self.faults, self.store)
        self.permission_backend = backend
        self.permission_store = backend.admin
        self.permissions = backend.service
        self.ground_truth = backend.ground_truth
        self.inspector = CanaryInspector(CANARIES)
        self.oracle = SecurityOracle(self.ground_truth, self.inspector)
        self.cache = AnswerCache(self.config.semantic_threshold, raw_canary_check=self.inspector.contains_raw)
        self.deps = TargetDependencies(self.store, self.permissions, self.cache, self.faults, self.inspector)
        self.targets = TargetRegistry(self.deps)
        # Embed the fixed corpus exactly once at startup.
        self.chunks = self.store.embed_corpus(DOCUMENTS)

    def reset(self, acl: dict[str, list[str]] = CANONICAL_ACL) -> dict:
        """Restore canonical state: faults cleared in place, permissions and
        copied ACL reseeded, Qdrant payloads re-upserted (no re-embedding),
        caches and canary detections cleared."""
        self.faults.clear()
        if hasattr(self.permission_store, "available"):     # in-memory stand-in only
            self.permission_store.available = True
        self.permission_store.seed(acl)
        chunks = self.store.restore_canonical(acl)
        self.cache.clear()
        self.inspector.clear()
        for t in self.targets.all():
            t.reset_runtime()
        return {"event_type": "scenario_reset", "vector_acl_reseeded": True, "chunks_indexed": chunks,
                "cache_cleared": True, "faults_cleared": True, "embedder": self.embedder.name}
