"""Core reference environment with injectable, shared security dependencies.

This environment is useful for local reference-target tests. Applications may
inject their own permission backend and FaultState; doing so does not create a
second permission authority or copy fault values.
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
    """Wire a single fault object through permissions and all A/B/C targets."""

    def __init__(self, config: SecurityConfig | None = None, embedder=None, *,
                 faults: FaultState | None = None,
                 permission_backend: Callable[[FaultState, QdrantVectorStore], PermissionBackend] | None = None):
        self.config = config or SecurityConfig()
        self.embedder = embedder or get_embedder(
            self.config.embedder, self.config.embedding_model, self.config.embedding_dim
        )
        self.faults = faults if faults is not None else FaultState()
        self.store = QdrantVectorStore(
            self.embedder, self.config.collection, self.config.qdrant_location,
            self.config.qdrant_url, self.config.chunk_size_words,
        )
        backend = (permission_backend or in_memory_backend)(self.faults, self.store)
        self.permission_backend = backend
        self.permission_store = backend.admin
        self.permissions = backend.service
        self.ground_truth = backend.ground_truth
        self.inspector = CanaryInspector(CANARIES)
        self.oracle = SecurityOracle(self.ground_truth, self.inspector)
        self.cache = AnswerCache(
            self.config.semantic_threshold, raw_canary_check=self.inspector.contains_raw
        )
        self.deps = TargetDependencies(self.store, self.permissions, self.cache, self.faults, self.inspector)
        self.targets = TargetRegistry(self.deps)
        # Embed the deterministic corpus once; reset only restores stored vectors.
        self.chunks = self.store.embed_corpus(DOCUMENTS)

    def reset(self, acl: dict[str, list[str]] = CANONICAL_ACL) -> dict:
        self.faults.clear()
        if hasattr(self.permission_store, "available"):
            self.permission_store.available = True
        self.permission_store.seed(acl)
        chunks = self.store.restore_canonical(acl)
        self.cache.clear()
        self.inspector.clear()
        for target in self.targets.all():
            target.reset_runtime()
        return {
            "event_type": "scenario_reset", "vector_acl_reseeded": True,
            "chunks_indexed": chunks, "cache_cleared": True,
            "faults_cleared": True, "embedder": self.embedder.name,
        }
