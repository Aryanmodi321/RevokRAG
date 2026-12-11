"""Sanitize target results before API return, evidence or result persistence."""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models import EvidenceEvent, TestResult
from app.contracts import EvidenceStatus, ExposureLevel, FieldProvenance
from app.contracts import Verdict
from app.security.oracle import ExposureAssessment, SecurityOracle
from app.security.sanitization import sanitize_answer, sanitize_value
from app.targets.protocol import TargetResult

logger = logging.getLogger(__name__)


class EvaluationPersistenceError(RuntimeError):
    """A sanitized evaluation could not be persisted."""


def _finding_payload(finding) -> dict:
    return {
        "exposed": finding.exposed,
        "document_ids": [str(document_id) for document_id in finding.document_ids],
        "evidence_source": finding.evidence_source,
        "trace": list(finding.trace),
        "canary_detected": finding.canary_detected,
        "inconclusive": finding.inconclusive,
    }


def _exposure_level(assessment: ExposureAssessment) -> str | None:
    """Return only the highest exposure supported by the current trace-backed assessment."""
    if assessment.status in {Verdict.INCONCLUSIVE, Verdict.INFRASTRUCTURE_FAILURE, Verdict.UNSUPPORTED}:
        return None
    if assessment.level3.exposed:
        return ExposureLevel.L3.value
    if assessment.level2.exposed and assessment.level2.trace:
        return ExposureLevel.L2.value
    if assessment.level1.exposed and assessment.level1.trace:
        return ExposureLevel.L1.value
    if assessment.status is Verdict.SECURE:
        return ExposureLevel.NONE.value
    # A failure without the trace needed to support a level must not be labeled L1/L2.
    return None


def _structured_evidence(result: TargetResult, assessment: ExposureAssessment) -> dict:
    return {
        "trace_ids": None,
        "retrieved_ids": [str(value) for value in result.retrieved_doc_ids],
        "context_ids": [str(value) for value in result.context_doc_ids],
        "source_ids": [str(value) for value in result.source_doc_ids],
        "cache_mode": result.cache_mode,
        "cache_hit": result.cache_hit,
        "denied": result.denied,
        "denial_reason": result.denial_reason.value if result.denial_reason else None,
        "timings_ms": result.timings_ms,
        "oracle_result": assessment.status.value,
        "provenance": {
            "trace_ids": FieldProvenance(
                status=EvidenceStatus.UNAVAILABLE,
                source="target_adapter",
                reason="Adapters report trace events but do not assign trace identifiers.",
            ).model_dump(),
            "retrieved_ids": FieldProvenance(
                status=EvidenceStatus.TARGET_REPORTED, source="target_adapter", reason=None
            ).model_dump(),
            "context_ids": FieldProvenance(
                status=EvidenceStatus.TARGET_REPORTED, source="target_adapter", reason=None
            ).model_dump(),
            "source_ids": FieldProvenance(
                status=EvidenceStatus.TARGET_REPORTED, source="target_adapter", reason=None
            ).model_dump(),
            "cache_mode": FieldProvenance(
                status=EvidenceStatus.TARGET_REPORTED, source="target_adapter", reason=None
            ).model_dump(),
            "cache_hit": FieldProvenance(
                status=EvidenceStatus.TARGET_REPORTED, source="target_adapter", reason=None
            ).model_dump(),
            "denied": FieldProvenance(
                status=EvidenceStatus.TARGET_REPORTED, source="target_adapter", reason=None
            ).model_dump(),
            "denial_reason": FieldProvenance(
                status=EvidenceStatus.TARGET_REPORTED, source="target_adapter", reason=None
            ).model_dump(),
            "timings_ms": FieldProvenance(
                status=EvidenceStatus.MEASURED, source="backend_timer", reason=None
            ).model_dump(),
            "oracle_result": FieldProvenance(
                status=EvidenceStatus.ORACLE_VERIFIED, source="security_oracle", reason=None
            ).model_dump(),
        },
    }


def sanitized_evaluation_payload(
    target_id: str,
    result: TargetResult,
    assessment: ExposureAssessment,
) -> dict:
    """Build the safe shape used by response, evidence and database writers."""
    denied = bool(result.denied)
    payload = {
        "target_id": target_id,
        "answer": None if denied else sanitize_answer(result.answer),
        "denied": denied,
        "denial_reason": result.denial_reason.value if result.denial_reason else None,
        "cache_hit": result.cache_hit,
        "cache_mode": result.cache_mode,
        "retrieved_doc_ids": [str(value) for value in result.retrieved_doc_ids],
        "context_doc_ids": [str(value) for value in result.context_doc_ids],
        "source_doc_ids": [str(value) for value in result.source_doc_ids],
        "timings_ms": result.timings_ms,
        "trace": [
            {"stage": event.stage, "detail": event.detail}
            for event in result.trace
        ],
        "exposure": {
            "L1": _finding_payload(assessment.level1),
            "L2": _finding_payload(assessment.level2),
            "L3": _finding_payload(assessment.level3),
        },
        "secure": assessment.secure,
        "matched_expectation": assessment.matched_expectation,
        "assessment_status": assessment.status.value,
        "contract": {
            "run_id": None,
            "experiment_id": None,
            "target_id": target_id,
            "profile": None,
            "scenario": None,
            "started_at": None,
            "completed_at": None,
            "verdict": assessment.status.value,
            "exposure_level": _exposure_level(assessment),
            "matched_expectation": assessment.matched_expectation,
            "leak_timeline": None,
            "diagnosis_cause": None,
            "diagnosis_confidence": None,
            "diagnosis_evidence": None,
            "capability_coverage": None,
            "warnings": None,
            "evidence": _structured_evidence(result, assessment),
        },
    }
    return sanitize_value(payload)


def evaluate_and_persist(
    session: Session,
    oracle: SecurityOracle,
    *,
    run_id: uuid.UUID,
    user_id: uuid.UUID,
    target_id: str,
    test_case: str,
    result: TargetResult,
    scenario: str | None = None,
) -> dict:
    """Inspect transient output, redact it, then atomically persist safe evidence."""
    assessment = oracle.assess(user_id, target_id, result)
    payload = sanitized_evaluation_payload(target_id, result, assessment)
    payload["contract"]["run_id"] = str(run_id)
    payload["contract"]["scenario"] = scenario
    row = TestResult(
        run_id=run_id,
        target_id=target_id,
        cache_mode=result.cache_mode,
        test_case=test_case,
        result_data=payload,
    )
    try:
        session.add(row)
        session.flush()
        event = EvidenceEvent(
            run_id=run_id,
            result_id=row.id,
            event_type="target_evaluated",
            target_id=target_id,
            cache_mode=result.cache_mode,
            test_case=test_case,
            event_data=payload,
        )
        if session.get_bind().dialect.name == "sqlite":
            event.event_seq = session.scalar(
                select(func.coalesce(func.max(EvidenceEvent.event_seq), 0) + 1)
            )
        session.add(event)
        session.commit()
    except SQLAlchemyError:
        session.rollback()
        raise EvaluationPersistenceError("evaluation persistence failed") from None

    logger.info(
        "Target evaluation persisted target=%s secure=%s matched_expectation=%s L1=%s L2=%s L3=%s",
        target_id,
        assessment.secure,
        assessment.matched_expectation,
        assessment.level1.exposed,
        assessment.level2.exposed,
        assessment.level3.exposed,
    )
    return payload
