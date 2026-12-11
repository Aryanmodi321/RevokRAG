"""Shared typed contract for all RAG target adapters."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol, runtime_checkable
import uuid

from app.core.faults import FaultState


class CacheMode(StrEnum):
    NONE = "none"
    EXACT = "exact"
    SEMANTIC = "semantic"
    REVALIDATING = "revalidating"


class DenialReason(StrEnum):
    AUTHORIZATION_UNAVAILABLE = "AUTHORIZATION_UNAVAILABLE"
    NOT_AUTHORIZED = "NOT_AUTHORIZED"
    NO_AUTHORIZED_RESULTS = "NO_AUTHORIZED_RESULTS"
    CACHE_REVALIDATION_FAILED = "CACHE_REVALIDATION_FAILED"


@dataclass(frozen=True)
class TraceEvent:
    stage: str
    detail: str


@dataclass
class TargetResult:
    answer: str | None
    denied: bool
    denial_reason: DenialReason | None
    cache_hit: bool
    cache_mode: str
    retrieved_doc_ids: list[uuid.UUID] = field(default_factory=list)
    context_doc_ids: list[uuid.UUID] = field(default_factory=list)
    source_doc_ids: list[uuid.UUID] = field(default_factory=list)
    timings_ms: dict[str, float] = field(default_factory=dict)
    trace: list[TraceEvent] = field(default_factory=list)
    # Safe, transient canary handoff; identifiers only, never answer text.
    canary_detected: bool = False
    canary_doc_ids: list[uuid.UUID] = field(default_factory=list)
    canary_detection_source: str | None = None


@runtime_checkable
class TargetAdapter(Protocol):
    target_id: str

    def query(
        self,
        user_id: uuid.UUID,
        query: str,
        cache_mode: CacheMode | str,
        fault_state: FaultState,
    ) -> TargetResult: ...
