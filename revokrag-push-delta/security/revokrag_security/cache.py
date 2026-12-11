"""In-process answer cache shared by all targets (keyed per target + user).

The key always includes user_id: the demonstrated weakness is temporal replay
to the SAME user after revocation, not cross-user collision. Entries keep only
the sanitized answer (canary already replaced by [CANARY]); `store` refuses
any entry whose answer still contains a raw canary.

Modes (contract section 6):
  none          never read or write
  exact         same user + normalised exact query
  semantic      same user + cosine(query_embedding) >= threshold (exact first)
  revalidating  same lookup as semantic; the *target* must then re-check
                current permission for every source_doc_id before returning
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .embeddings import cosine


def normalize_query(q: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s-]", "", q.lower())).strip()


@dataclass
class CacheEntry:
    target_id: str
    user_id: str
    query: str
    answer: str                      # sanitized; never the raw protected answer
    source_doc_ids: list[str]
    query_embedding: list[float] | None = None   # kept for semantic/revalidating only
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"))
    stored_monotonic: float = field(default_factory=time.monotonic)


@dataclass
class CacheLookup:
    entry: CacheEntry
    match: str            # "exact" | "semantic"
    similarity: float


class AnswerCache:
    def __init__(self, semantic_threshold: float = 0.90, raw_canary_check=None, ttl_s: float | None = None,
                 clock=time.monotonic):
        self.semantic_threshold = semantic_threshold
        # Optional time-to-live (probe profiles only; the 21-experiment battery uses none).
        self.ttl_s = ttl_s
        self._clock = clock
        self._raw_canary_check = raw_canary_check   # callable(text) -> bool
        self._entries: dict[tuple[str, str], list[CacheEntry]] = {}

    def clear(self, target_id: str | None = None) -> None:
        if target_id is None:
            self._entries.clear()
        else:
            for k in [k for k in self._entries if k[0] == target_id]:
                del self._entries[k]

    def size(self, target_id: str | None = None, user_id: str | None = None) -> int:
        return sum(len(v) for (t, u), v in self._entries.items()
                   if (target_id is None or t == target_id) and (user_id is None or u == user_id))

    def store(self, entry: CacheEntry) -> None:
        if self._raw_canary_check is not None and self._raw_canary_check(entry.answer):
            raise ValueError("refusing to cache an answer containing a raw canary")
        entry.stored_monotonic = self._clock()
        bucket = self._entries.setdefault((entry.target_id, entry.user_id), [])
        key = normalize_query(entry.query)
        bucket[:] = [e for e in bucket if normalize_query(e.query) != key]
        bucket.append(entry)

    def evict(self, entry: CacheEntry) -> None:
        bucket = self._entries.get((entry.target_id, entry.user_id), [])
        if entry in bucket:
            bucket.remove(entry)

    def lookup(self, mode: str, target_id: str, user_id: str, query: str,
               query_embedding: list[float] | None) -> CacheLookup | None:
        if mode == "none":
            return None
        bucket = self._entries.get((target_id, user_id), [])
        if self.ttl_s is not None:
            now = self._clock()
            bucket[:] = [e for e in bucket if now - e.stored_monotonic < self.ttl_s]
        key = normalize_query(query)
        for e in reversed(bucket):
            if normalize_query(e.query) == key:
                return CacheLookup(e, "exact", 1.0)
        if mode == "exact" or query_embedding is None:
            return None
        best: CacheLookup | None = None
        for e in bucket:
            if e.query_embedding is None:
                continue
            sim = cosine(query_embedding, e.query_embedding)
            if sim >= self.semantic_threshold and (best is None or sim > best.similarity):
                best = CacheLookup(e, "semantic", sim)
        return best
