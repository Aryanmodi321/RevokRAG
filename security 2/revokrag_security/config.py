from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class SecurityConfig:
    # "auto" tries FastEmbed BAAI/bge-small-en and falls back to the
    # deterministic hashing embedder; "fastembed" or "hash" force one.
    embedder: str = field(default_factory=lambda: os.getenv("REVOKRAG_EMBEDDER", "auto"))
    embedding_model: str = "BAAI/bge-small-en"
    embedding_dim: int = 384
    # ":memory:" = embedded local Qdrant (no server). Set QDRANT_URL to use
    # the docker-compose Qdrant instead.
    qdrant_location: str = field(default_factory=lambda: os.getenv("QDRANT_LOCATION", ":memory:"))
    qdrant_url: str | None = field(default_factory=lambda: os.getenv("QDRANT_URL"))
    collection: str = "revokrag_chunks"
    chunk_size_words: int = 60
    semantic_threshold: float = field(
        default_factory=lambda: float(os.getenv("REVOKRAG_SEMANTIC_THRESHOLD", "0.90"))
    )
