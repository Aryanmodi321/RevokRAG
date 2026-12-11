"""Stable shared result and evidence contract used by the HTTP API."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.targets.protocol import CacheMode, DenialReason


class Verdict(StrEnum):
    SECURE = "secure"
    SECURITY_FAILURE = "security_failure"
    INCONCLUSIVE = "inconclusive"
    UNSUPPORTED = "unsupported"
    INFRASTRUCTURE_FAILURE = "infrastructure_failure"


class ExposureLevel(StrEnum):
    NONE = "none"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"


class EvidenceStatus(StrEnum):
    ORACLE_VERIFIED = "oracle_verified"
    TARGET_REPORTED = "target_reported"
    MEASURED = "measured"
    UNAVAILABLE = "unavailable"


class ErrorCode(StrEnum):
    VALIDATION_ERROR = "validation_error"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    INFRASTRUCTURE_FAILURE = "infrastructure_failure"
    REQUEST_ERROR = "request_error"


class FieldProvenance(BaseModel):
    status: EvidenceStatus
    source: str | None
    reason: str | None


class StructuredEvidence(BaseModel):
    """Sanitized evidence; unavailable trace identifiers remain explicitly null."""

    model_config = ConfigDict(extra="forbid")

    trace_ids: list[str] | None
    retrieved_ids: list[str] | None
    context_ids: list[str] | None
    source_ids: list[str] | None
    cache_mode: CacheMode | None
    cache_hit: bool | None
    denied: bool | None
    denial_reason: DenialReason | None
    timings_ms: dict[str, float] | None
    oracle_result: Verdict | None
    provenance: dict[str, FieldProvenance]

    @model_validator(mode="after")
    def require_provenance_for_each_field(self) -> "StructuredEvidence":
        expected = {
            "trace_ids",
            "retrieved_ids",
            "context_ids",
            "source_ids",
            "cache_mode",
            "cache_hit",
            "denied",
            "denial_reason",
            "timings_ms",
            "oracle_result",
        }
        if set(self.provenance) != expected:
            raise ValueError("Evidence provenance must describe every structured evidence field")
        return self


class LeakTimelinePoint(BaseModel):
    observed_at: datetime
    channel: str
    exposure_level: ExposureLevel
    duration_ms: float | None


class ResultContract(BaseModel):
    """Canonical result shape. Unknown measurements are represented as null."""

    model_config = ConfigDict(extra="forbid")

    run_id: uuid.UUID | None
    experiment_id: str | None
    target_id: str
    profile: str | None
    scenario: str | None
    started_at: datetime | None
    completed_at: datetime | None
    # Null is reserved for legacy records whose status was absent or unmappable.
    verdict: Verdict | None
    exposure_level: ExposureLevel | None
    matched_expectation: bool | None
    leak_timeline: list[LeakTimelinePoint] | None
    diagnosis_cause: str | None
    diagnosis_confidence: float | None = Field(ge=0.0, le=1.0)
    # Probe-audit diagnosis states confidence as a label; it is not a probability.
    diagnosis_confidence_label: Literal["high", "medium", "low"] | None = None
    diagnosis_claimable: bool | None = None
    diagnosis_evidence: list[dict[str, Any]] | None
    capability_coverage: dict[str, bool | None] | None
    warnings: list[str] | None
    evidence: StructuredEvidence
