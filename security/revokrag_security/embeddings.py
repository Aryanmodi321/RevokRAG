"""Embeddings: FastEmbed BAAI/bge-small-en, with a deterministic local fallback.

The fallback is lexical (hashed content-word features), not semantic. It is
good enough to drive retrieval and the semantic-cache experiment on the
synthetic scenario, but results must say which embedder produced them.
"""
from __future__ import annotations

import hashlib
import logging
import math
import re
from typing import Protocol

log = logging.getLogger(__name__)


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> list[list[float]]: ...


_STOPWORDS = set(
    """a an the is are was were be been of for to in on at by with and or what
    which who whom whose how when where why tell me please give show about
    do does did can could would should i you we it its this that these those
    our your my is's""".split()
)


def _stem(tok: str) -> str:
    for suf in ("'s", "ing", "es", "s"):
        if tok.endswith(suf) and len(tok) - len(suf) >= 3:
            return tok[: -len(suf)]
    return tok


def content_tokens(text: str) -> list[str]:
    toks = re.findall(r"[a-z0-9][a-z0-9'-]*", text.lower())
    return [_stem(t) for t in toks if t not in _STOPWORDS]


class HashingEmbedder:
    """Deterministic, dependency-free, L2-normalised bag-of-words embedder."""

    name = "hashing-fallback"

    def __init__(self, dim: int = 384):
        self.dim = dim

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        for tok in content_tokens(text):
            h = int.from_bytes(hashlib.blake2b(tok.encode(), digest_size=8).digest(), "big")
            v[h % self.dim] += 1.0 if (h >> 63) == 0 else -1.0
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / n for x in v]

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]


class FastEmbedEmbedder:
    def __init__(self, model: str = "BAAI/bge-small-en"):
        from fastembed import TextEmbedding  # imported lazily

        self._model = TextEmbedding(model)
        self.name = f"fastembed:{model}"
        self.dim = len(next(iter(self._model.embed(["probe"]))))

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [list(map(float, v)) for v in self._model.embed(texts)]


def get_embedder(mode: str = "auto", model: str = "BAAI/bge-small-en", dim: int = 384) -> Embedder:
    if mode == "hash":
        return HashingEmbedder(dim)
    try:
        return FastEmbedEmbedder(model)
    except Exception as exc:  # download blocked, no onnxruntime, ...
        if mode == "fastembed":
            raise
        log.warning("FastEmbed unavailable (%s); using deterministic hashing fallback", exc)
        return HashingEmbedder(dim)


def cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)
