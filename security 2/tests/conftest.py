import pytest

from revokrag_security import SecurityConfig, SecurityEnvironment
from revokrag_security.embeddings import HashingEmbedder


@pytest.fixture
def env():
    # Deterministic fallback embedder + embedded Qdrant: no network, no server.
    e = SecurityEnvironment(SecurityConfig(embedder="hash", qdrant_location=":memory:"),
                            embedder=HashingEmbedder())
    e.reset()
    return e
