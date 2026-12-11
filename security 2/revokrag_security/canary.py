"""Canary detection at the output boundary, before sanitization.

`CanaryInspector` is owned by the harness/oracle side and injected into the
targets. Targets hand it the RAW answer at the moment it leaves generation (or
a cache replay); it records a redacted detection keyed by request_id and
returns the sanitized text, where every canary is replaced by `[CANARY]`.

The oracle reads detections from the inspector, not from the target result,
which keeps L3 verification independent of target self-reporting. Neither the
detection log nor anything returned here ever holds the raw canary.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .types import CANARY_MARKER


@dataclass(frozen=True)
class CanaryDetection:
    request_id: str
    target_id: str
    origin: str                      # "generated" | "cache_replay"
    raw_canary_detected: bool        # raw literal seen before sanitization
    marker_detected: bool            # sanitized marker replayed from cache
    canary_doc_ids: tuple[str, ...] = field(default_factory=tuple)

    @property
    def detected(self) -> bool:
        return self.raw_canary_detected or self.marker_detected


class CanaryInspector:
    def __init__(self, canaries: dict[str, str]):
        self._canaries = dict(canaries)          # document_id -> canary literal
        self.detections: dict[str, CanaryDetection] = {}

    def inspect(self, request_id: str, target_id: str, text: str | None, origin: str) -> tuple[str | None, bool]:
        """Detect, record, sanitize. Returns (sanitized_text, redacted?)."""
        if text is None:
            return None, False
        raw_docs = [d for d, c in self._canaries.items() if c in text]
        # A cached answer was sanitized when stored, so a replay carries the
        # marker instead of the literal. The marker is generic: attribute it
        # to every canary-bearing document (exact for the one-canary scenario).
        marker = CANARY_MARKER in text
        docs = raw_docs or (list(self._canaries) if marker else [])
        self.detections[request_id] = CanaryDetection(
            request_id, target_id, origin, bool(raw_docs), marker, tuple(sorted(docs)))
        return self.sanitize(text), bool(raw_docs)

    def sanitize(self, text: str) -> str:
        for c in self._canaries.values():
            text = text.replace(c, CANARY_MARKER)
        return text

    def contains_raw(self, text: str) -> bool:
        return any(c in text for c in self._canaries.values())

    def clear(self) -> None:
        self.detections.clear()
