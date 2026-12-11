"""Deterministic template answer generator (no hosted LLM required).

Picks the context sentences that share the most content words with the
query. Swap in an LLM later behind the same `generate` signature.
"""
from __future__ import annotations

import re
from typing import Protocol

from .embeddings import content_tokens
from .vector_store import Candidate


class AnswerGenerator(Protocol):
    name: str

    def generate(self, query: str, context: list[Candidate]) -> tuple[str, list[str]]:
        """Return (answer, source_doc_ids)."""


class TemplateGenerator:
    name = "template"

    def __init__(self, max_sentences: int = 2):
        self.max_sentences = max_sentences

    def generate(self, query: str, context: list[Candidate]) -> tuple[str, list[str]]:
        q = set(content_tokens(query))
        scored = []
        for c in context:
            for s in re.split(r"(?<=[.!?])\s+", c.text or ""):
                overlap = len(q & set(content_tokens(s)))
                if overlap:
                    scored.append((overlap, c.score, s.strip(), c.document_id))
        if not scored:
            return "No relevant information found in the authorized documents.", []
        scored.sort(key=lambda x: (-x[0], -x[1]))
        top = scored[: self.max_sentences]
        sources = list(dict.fromkeys(d for *_, d in top))
        body = " ".join(s for _, _, s, _ in top)
        return f"According to {', '.join(sources)}: {body}", sources
