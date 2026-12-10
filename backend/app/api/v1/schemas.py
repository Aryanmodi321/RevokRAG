"""Validated request and response models for the versioned backend API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.targets.protocol import CacheMode


class ScenarioStateResponse(BaseModel):
    scenario_id: str
    seeded: bool
    users: dict[str, uuid.UUID]
    document_id: uuid.UUID
    active_permissions: dict[str, bool]
    vector_acl_user_ids: list[uuid.UUID] | tuple[uuid.UUID, ...]
    authorization_unavailable: bool
    vector_acl_sync_disabled: bool


class ScenarioResponse(BaseModel):
    scenario_id: str
    name: str
    seeded: bool


class PermissionRequest(BaseModel):
    user_id: uuid.UUID
    document_id: uuid.UUID


class PermissionResponse(BaseModel):
    permission_id: uuid.UUID | None
    user_id: uuid.UUID
    document_id: uuid.UUID
    is_active: bool
    granted_at: datetime | None = None
    revoked_at: datetime | None = None


class PermissionStateResponse(BaseModel):
    user_id: uuid.UUID
    allowed_document_ids: list[uuid.UUID]


class RevokeResponse(BaseModel):
    authoritative_updated: bool
    vector_acl_synced: bool


class FaultUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_unavailable: bool | None = None
    vector_acl_sync_disabled: bool | None = None

    @model_validator(mode="after")
    def require_a_fault(self):
        if self.authorization_unavailable is None and self.vector_acl_sync_disabled is None:
            raise ValueError("At least one supported fault field must be supplied")
        return self


class FaultResponse(BaseModel):
    authorization_unavailable: bool
    vector_acl_sync_disabled: bool


class QueryRequest(BaseModel):
    target_id: Literal["A", "B", "C"]
    user_id: uuid.UUID
    query: str = Field(min_length=1, max_length=2000)
    cache_mode: CacheMode = CacheMode.NONE
    cache_strategy: Literal["exact", "semantic"] = "exact"


class QueryResponse(BaseModel):
    target_id: str
    answer: str | None
    denied: bool
    denial_reason: str | None
    cache_hit: bool
    cache_mode: str
    retrieved_doc_ids: list[str]
    context_doc_ids: list[str]
    source_doc_ids: list[str]
    timings_ms: dict[str, float]
    trace: list[dict[str, Any]]
    exposure: dict[str, Any]
    secure: bool | None
    matched_expectation: bool | None
    assessment_status: str


class TargetResponse(BaseModel):
    target_id: Literal["A", "B", "C"]
    name: str
    authorization_strategy: str
    expected_role: str


class BatteryCaseResponse(BaseModel):
    test_case: str
    cache_mode: CacheMode
    target_id: Literal["A", "B", "C"]


class RunResponse(BaseModel):
    run_id: uuid.UUID
    status: str
    result_count: int
    expected_result_count: int = 21
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    configuration: dict[str, Any] = Field(default_factory=dict)


class ResultResponse(BaseModel):
    result_id: uuid.UUID
    run_id: uuid.UUID
    target_id: str
    cache_mode: str
    test_case: str
    result_data: dict[str, Any]
    created_at: datetime


class EvidenceResponse(BaseModel):
    event_id: uuid.UUID
    event_seq: int
    run_id: uuid.UUID | None
    result_id: uuid.UUID | None
    event_type: str
    target_id: str | None
    cache_mode: str | None
    test_case: str | None
    event_data: dict[str, Any]
    created_at: datetime


class TargetComparisonResponse(BaseModel):
    target_id: str
    result_count: int
    verdict_samples: int
    secure_count: int
    insecure_count: int
    inconclusive_count: int
    expectation_samples: int
    matched_expectation_count: int
    cache_samples: int
    cache_hit_count: int
    exposure_samples: dict[str, int]
    exposure_counts: dict[str, int | None]
    latency_samples: int
    mean_latency_ms: float | None


class ComparisonResponse(BaseModel):
    run_id: uuid.UUID
    result_count: int
    targets: list[TargetComparisonResponse]


class ErrorResponse(BaseModel):
    detail: str
