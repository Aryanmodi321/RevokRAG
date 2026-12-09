"""Shared types for the security & retrieval layer.

QueryRequest, TargetQueryResult and TargetAdapter follow section 6 of the
API & Integration Contract exactly. `trace` is the one addition: an optional,
redacted list of what the target did (decision source, cache eviction, ...)
so the backend's EvidenceLogger can emit events without re-implementing
target logic. It defaults to empty, so the frozen shape still validates.
"""
from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel, Field

TARGET_IDS = ("target-a", "target-b", "target-c")
CACHE_MODES = ("none", "exact", "semantic", "revalidating")


class DenialReason:
    """Stable denial_reason codes returned by targets."""

    NOT_AUTHORIZED = "not_authorized"
    NO_AUTHORIZED_DOCUMENTS = "no_authorized_documents"
    AUTHZ_UNAVAILABLE = "authorization_unavailable"
    CACHE_REVALIDATION_FAILED = "cache_revalidation_failed"


class QueryRequest(BaseModel):
    user_id: str
    query: str
    cache_mode: str
    top_k: int = 3


class TraceEvent(BaseModel):
    """Redacted observation. Never holds chunk text, answers or the canary."""

    event_type: str
    details: dict[str, Any] = Field(default_factory=dict)


class TargetQueryResult(BaseModel):
    answer: str | None
    retrieved_doc_ids: list[str]
    context_doc_ids: list[str]
    source_doc_ids: list[str]
    cache_hit: bool
    cache_mode: str
    latency_ms: float
    authorization_latency_ms: float
    denied: bool
    denial_reason: str | None = None
    trace: list[TraceEvent] = Field(default_factory=list)


class FaultState(BaseModel):
    acl_sync_enabled: bool = True
    authz_store_available: bool = True


class TargetAdapter(Protocol):
    target_id: str

    def reset_runtime(self) -> None: ...
    def set_faults(self, faults: dict) -> None: ...
    def query(self, request: QueryRequest) -> TargetQueryResult: ...
