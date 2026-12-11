"""Validated request and response models for the versioned backend API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
import uuid

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator

from app.contracts import ErrorCode, ExposureLevel, ResultContract, StructuredEvidence, Verdict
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
    authz_store_unavailable: bool
    acl_sync_disabled: bool

    @classmethod
    def from_state(cls, state) -> "ScenarioStateResponse":
        return cls(
            scenario_id=state.scenario_id,
            seeded=state.seeded,
            users=state.users,
            document_id=state.document_id,
            active_permissions=state.active_permissions,
            vector_acl_user_ids=state.vector_acl_user_ids,
            authorization_unavailable=state.authorization_unavailable,
            vector_acl_sync_disabled=state.vector_acl_sync_disabled,
            authz_store_unavailable=state.authorization_unavailable,
            acl_sync_disabled=state.vector_acl_sync_disabled,
        )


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

    authz_store_unavailable: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("authz_store_unavailable", "authorization_unavailable"),
    )
    acl_sync_disabled: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("acl_sync_disabled", "vector_acl_sync_disabled"),
    )

    @model_validator(mode="before")
    @classmethod
    def reject_conflicting_legacy_aliases(cls, values):
        if not isinstance(values, dict):
            return values
        pairs = (
            ("authz_store_unavailable", "authorization_unavailable"),
            ("acl_sync_disabled", "vector_acl_sync_disabled"),
        )
        for canonical, legacy in pairs:
            if canonical in values and legacy in values and values[canonical] != values[legacy]:
                raise ValueError(f"Conflicting values supplied for {canonical}")
        return values

    @model_validator(mode="after")
    def require_a_fault(self):
        if self.authz_store_unavailable is None and self.acl_sync_disabled is None:
            raise ValueError("At least one supported fault field must be supplied")
        return self


class FaultResponse(BaseModel):
    authz_store_unavailable: bool
    acl_sync_disabled: bool
    # Deprecated compatibility fields backed by the same FaultState values.
    authorization_unavailable: bool
    vector_acl_sync_disabled: bool


class QueryRequest(BaseModel):
    target_id: str = Field(pattern=r"^(A|B|C|acme)$")
    user_id: uuid.UUID
    query: str = Field(min_length=1, max_length=2000)
    cache_mode: CacheMode = CacheMode.NONE
    cache_strategy: Literal["exact", "semantic"] = "exact"


class QueryResponse(BaseModel):
    contract: ResultContract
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
    target_id: str
    name: str
    adapter_type: Literal["reference", "http"]
    profile: str | None
    mode: Literal["black-box", "trace"]
    capabilities: list[str]
    health: Literal["healthy", "unhealthy", "unknown"]
    authorization_strategy: str
    expected_role: str


class TargetHealthResponse(BaseModel):
    target_id: str
    health: Literal["healthy", "unhealthy", "unknown"]
    acl_sync: dict[str, Any] | None = None


class TargetCapabilitiesResponse(BaseModel):
    target_id: str
    capabilities: list[str]


class TargetProfileResponse(BaseModel):
    target_id: str
    profile: str | None


class AcmeLifecycleResponse(BaseModel):
    target_id: Literal["acme"] = "acme"
    scenario_id: str
    completed: bool


class AcmeFaultUpdate(BaseModel):
    authz_store_unavailable: bool


class AcmeFaultResponse(BaseModel):
    target_id: Literal["acme"] = "acme"
    authz_store_unavailable: bool


class SuiteResponse(BaseModel):
    suite_id: str
    name: str
    available: bool
    configuration_count: int | None
    reason_unavailable: str | None = None


class DashboardMetricsResponse(BaseModel):
    total_runs: int
    secure_runs: int
    security_failure_runs: int
    inconclusive_runs: int
    unsupported_runs: int
    infrastructure_failure_runs: int
    unclassified_runs: int
    verdict_distribution: dict[Verdict, int]
    exposure_distribution: dict[ExposureLevel, int]


class ProbeAuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: Literal["A", "B", "C", "acme"]
    profile: str | None = None
    mode: Literal["black-box", "trace-assisted"] = "trace-assisted"
    cache_mode: Literal["none", "exact", "semantic", "revalidating"] | None = None
    cache_strategy: Literal["exact", "semantic"] = "exact"
    window_s: float = Field(default=5.0, gt=0, le=120)
    interval_s: float = Field(default=1.0, ge=0, le=10)
    outage_check: bool = True
    outage_window_s: float = Field(default=2.0, gt=0, le=60)
    min_probes_per_kind: int = Field(default=2, ge=1, le=20)
    # Optional override. When omitted, the backend uses the known expectation
    # for the deployment (all Acme profiles; A/B/C without a non-revalidating
    # cache) and leaves it unset otherwise.
    expected: Verdict | None = None


class ProbeAuditProgress(BaseModel):
    """Live, in-memory progress of an active run. Phase names and counters only."""
    phase: Literal["starting", "preparing", "priming", "probing", "outage_priming",
                   "outage_check", "cleaning_up"]
    queries: int = 0
    revoked_at: datetime | None = None
    updated_at: datetime | None = None
    time_limit_reached: bool = False


class ProbeAuditStartResponse(BaseModel):
    run_id: uuid.UUID
    status: str
    suite_id: Literal["post-revocation-probe-audit"]
    target_id: str
    profile: str | None = None
    mode: str | None = None
    verdict: Verdict | None = None
    exposure_level: ExposureLevel | None = None
    matched_expectation: bool | None = None
    expected: Verdict | None = None
    diagnosis_matched: bool | None = None
    result_available: bool
    warnings: list[str] = Field(default_factory=list)
    configuration: dict[str, Any] = Field(default_factory=dict)
    progress: ProbeAuditProgress | None = None
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    max_run_seconds: float | None = None


class AcmeProfileResponse(BaseModel):
    profile: str
    acl_mode: str
    cache_mode: str
    cache_revalidate: bool
    authz_outage_fallback: str
    description: str
    active: bool


class AcmeProfilesResponse(BaseModel):
    registered: bool
    active_profile: str | None
    switch_instructions: str
    profiles: list[AcmeProfileResponse]


class SessionResponse(BaseModel):
    role: Literal["reader", "operator"]


class ProbeAuditResultResponse(BaseModel):
    result_id: uuid.UUID
    run_id: uuid.UUID
    target_id: str
    verdict: Verdict | None
    exposure_level: ExposureLevel | None
    matched_expectation: bool | None
    result: dict[str, Any]
    created_at: datetime


class ProbeAuditMetricsResponse(BaseModel):
    total_runs: int
    verdict_distribution: dict[Verdict, int]
    exposure_distribution: dict[ExposureLevel, int]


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
    contract: ResultContract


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
    evidence: StructuredEvidence | None = None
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
    code: ErrorCode
    verdict: Verdict | None = None
