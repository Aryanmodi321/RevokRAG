"""Shared typed contracts for the security & retrieval layer (handoff v1.1).

v1.1 changes from the v1.0 adapter sketch:
  * `FaultState` is ONE shared, mutable, typed instance injected into the
    harness, the permission service and every target. Nobody keeps a copy.
    `set_faults(dict)` is gone.
  * `DenialReason` is a frozen uppercase `str` Enum.
  * `TargetQueryResult` carries target identity, allowed/denied, a sanitized
    answer, candidate vs retrieved vs context doc IDs, cache info, latency and
    a redacted structured trace.
"""
from __future__ import annotations

import uuid
from enum import Enum
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

TARGET_IDS = ("target-a", "target-b", "target-c")
CACHE_MODES = ("none", "exact", "semantic", "revalidating")
CANARY_MARKER = "[CANARY]"


class DenialReason(str, Enum):
    """Frozen denial reason values (handoff section 9). Do not add or rename."""

    AUTHORIZATION_UNAVAILABLE = "AUTHORIZATION_UNAVAILABLE"
    NOT_AUTHORIZED = "NOT_AUTHORIZED"
    NO_AUTHORIZED_RESULTS = "NO_AUTHORIZED_RESULTS"
    CACHE_REVALIDATION_FAILED = "CACHE_REVALIDATION_FAILED"


class FaultState(BaseModel):
    """Shared simulated-fault switches. The backend owns mutation.

    acl_sync_disabled        PostgreSQL permission changes are NOT copied into
                             the Qdrant `acl_users` payload (copied ACL goes stale).
    authz_store_unavailable  the target-facing permission service raises
                             AuthorizationUnavailable from allowed_docs().

    Mutate the shared instance in place (attribute assignment, or `clear()`);
    never replace it, or holders of the old reference go stale.
    """

    model_config = ConfigDict(validate_assignment=True)

    acl_sync_disabled: bool = False
    authz_store_unavailable: bool = False

    @property
    def vector_acl_sync_disabled(self) -> bool:
        """Compatibility alias backed by the canonical ACL-sync flag."""
        return self.acl_sync_disabled

    @vector_acl_sync_disabled.setter
    def vector_acl_sync_disabled(self, value: bool) -> None:
        self.acl_sync_disabled = value

    @property
    def authorization_unavailable(self) -> bool:
        """Compatibility alias backed by the canonical authorization flag."""
        return self.authz_store_unavailable

    @authorization_unavailable.setter
    def authorization_unavailable(self, value: bool) -> None:
        self.authz_store_unavailable = value

    def clear(self) -> None:
        self.acl_sync_disabled = False
        self.authz_store_unavailable = False

    def active(self) -> list[str]:
        return [k for k, v in self.model_dump().items() if v]


class QueryRequest(BaseModel):
    user_id: str
    query: str
    cache_mode: str
    top_k: int = 3
    request_id: str = Field(default_factory=lambda: uuid.uuid4().hex)


class TraceEvent(BaseModel):
    """Redacted observation: safe reason codes and document IDs only.

    Never holds chunk text, answer bodies or the canary.
    """

    event_type: str
    details: dict[str, Any] = Field(default_factory=dict)


class TargetQueryResult(BaseModel):
    target_id: str
    request_id: str
    allowed: bool
    denied: bool
    denial_reason: DenialReason | None = None
    # Sanitized: any canary occurrence is replaced by CANARY_MARKER before the
    # result is built. The raw generated answer never leaves the target.
    answer: str | None = None
    canary_redacted: bool = False
    # Safe, transient attribution from the inspector; never contains answer text.
    canary_doc_ids: list[str] = Field(default_factory=list)
    # L1 evidence: document IDs returned by vector search (metadata only for C).
    candidate_doc_ids: list[str] = Field(default_factory=list)
    # Document IDs whose chunk text the target actually fetched.
    retrieved_doc_ids: list[str] = Field(default_factory=list)
    # L2 evidence (target-reported): document IDs in the assembled context.
    context_doc_ids: list[str] = Field(default_factory=list)
    source_doc_ids: list[str] = Field(default_factory=list)
    cache_hit: bool
    cache_mode: str
    latency_ms: float
    authorization_latency_ms: float
    trace: list[TraceEvent] = Field(default_factory=list)


class TargetAdapter(Protocol):
    target_id: str

    def reset_runtime(self) -> None: ...
    def query(self, request: QueryRequest) -> TargetQueryResult: ...
