"""Sanitize target results before API return, evidence or result persistence."""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models import EvidenceEvent, TestResult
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
) -> dict:
    """Inspect transient output, redact it, then atomically persist safe evidence."""
    assessment = oracle.assess(user_id, target_id, result)
    payload = sanitized_evaluation_payload(target_id, result, assessment)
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
