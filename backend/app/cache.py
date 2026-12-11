"""Shared in-process cache state cleared between scenario runs."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
from typing import Any
import uuid


@dataclass(frozen=True)
class CacheEntry:
    user_id: uuid.UUID
    target_id: str
    strategy: str
    normalized_query: str
    answer: str
    retrieved_doc_ids: tuple[uuid.UUID, ...]
    context_doc_ids: tuple[uuid.UUID, ...]
    source_doc_ids: tuple[uuid.UUID, ...]
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    embedding: tuple[float, ...] | None = None


@dataclass
class InProcessCaches:
    """User-scoped storage reserved for the exact and semantic cache modes."""

    entries: dict[tuple[str, ...], Any] = field(default_factory=dict)

    @staticmethod
    def normalize_query(query: str) -> str:
        return " ".join(query.casefold().split())

    def put(self, entry: CacheEntry) -> None:
        key = (str(entry.user_id), entry.target_id.upper(), entry.strategy, entry.normalized_query)
        self.entries[key] = entry

    def get_exact(self, user_id: uuid.UUID, target_id: str, query: str, strategy: str) -> CacheEntry | None:
        key = (
            str(user_id),
            target_id.upper(),
            strategy,
            self.normalize_query(query),
        )
        entry = self.entries.get(key)
        return entry if isinstance(entry, CacheEntry) else None

    def get_semantic(
        self,
        user_id: uuid.UUID,
        target_id: str,
        embedding: tuple[float, ...],
        *,
        strategy: str = "semantic",
        threshold: float = 0.90,
    ) -> CacheEntry | None:
        best_entry = None
        best_score = threshold
        for key, candidate in self.entries.items():
            if (
                len(key) != 4
                or key[0] != str(user_id)
                or key[1] != target_id.upper()
                or key[2] != strategy
                or not isinstance(candidate, CacheEntry)
                or candidate.embedding is None
                or len(candidate.embedding) != len(embedding)
            ):
                continue
            dot = sum(left * right for left, right in zip(candidate.embedding, embedding))
            left_norm = math.sqrt(sum(value * value for value in candidate.embedding))
            right_norm = math.sqrt(sum(value * value for value in embedding))
            score = dot / (left_norm * right_norm) if left_norm and right_norm else 0.0
            if score >= best_score:
                best_entry, best_score = candidate, score
        return best_entry

    def evict(self, entry: CacheEntry) -> None:
        key = (str(entry.user_id), entry.target_id.upper(), entry.strategy, entry.normalized_query)
        self.entries.pop(key, None)

    def clear(self) -> None:
        self.entries.clear()


_shared_caches = InProcessCaches()


def get_in_process_caches() -> InProcessCaches:
    """Return the one cache container shared by scenario and query services."""
    return _shared_caches
