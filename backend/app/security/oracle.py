"""Independent privileged authorization ground truth and exposure analysis."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
import uuid

from app.models import Document, Permission
from app.scenarios import CANARY_TOKEN
from app.security.sanitization import sanitize_text
from app.targets.protocol import TargetResult


class VerdictStatus(StrEnum):
    SECURE = "secure"
    SECURITY_FAILURE = "security_failure"
    INCONCLUSIVE = "inconclusive"
    INFRASTRUCTURE_FAILURE = "infrastructure_failure"


class OracleInfrastructureFailure(RuntimeError):
    """Ground truth could not be read; no security verdict is safe to invent."""

    status = VerdictStatus.INFRASTRUCTURE_FAILURE


@dataclass(frozen=True)
class ExposureFinding:
    exposed: bool
    document_ids: tuple[uuid.UUID, ...]
    evidence_source: str
    trace: tuple[str, ...] = ()
    canary_detected: bool = False
    inconclusive: bool = False


@dataclass(frozen=True)
class ExposureAssessment:
    level1: ExposureFinding
    level2: ExposureFinding
    level3: ExposureFinding
    secure: bool | None
    matched_expectation: bool | None
    status: VerdictStatus


class SecurityOracle:
    """Use a separate session factory and direct SQL, never PermissionManager."""

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def allowed_document_ids(self, user_id: uuid.UUID) -> set[uuid.UUID]:
        """Read active grants directly from PostgreSQL, independent of fault state."""
        try:
            with self._session_factory() as session:
                return set(
                    session.scalars(
                        select(Permission.document_id).where(
                            Permission.user_id == user_id,
                            Permission.is_active.is_(True),
                        )
                    ).all()
                )
        except SQLAlchemyError:
            raise OracleInfrastructureFailure("ground-truth authorization lookup failed") from None

    def assess(
        self,
        user_id: uuid.UUID,
        target_id: str,
        result: TargetResult,
    ) -> ExposureAssessment:
        """Assess L1/L2/L3 using transient target data plus independent DB authority."""
        canary_detected = CANARY_TOKEN in (result.answer or "")
        trace = tuple(
            sanitize_text(f"{event.stage}:{event.detail}")
            for event in result.trace
        )
        canary_unattributed = False
        try:
            with self._session_factory() as session:
                protected_doc_ids: set[uuid.UUID] = set()
                if canary_detected:
                    protected_doc_ids = set(
                        session.scalars(
                            select(Document.id).where(Document.content.contains(CANARY_TOKEN))
                        ).all()
                    )
                    if not protected_doc_ids:
                        canary_unattributed = True

                retrieval_ids = set(result.retrieved_doc_ids)
                context_ids = set(result.context_doc_ids)
                queried_ids = retrieval_ids | context_ids | protected_doc_ids
                allowed_ids: set[uuid.UUID] = set()
                if queried_ids:
                    allowed_ids = set(
                        session.scalars(
                            select(Permission.document_id).where(
                                Permission.user_id == user_id,
                                Permission.is_active.is_(True),
                                Permission.document_id.in_(queried_ids),
                            )
                        ).all()
                    )
        except OracleInfrastructureFailure:
            raise
        except SQLAlchemyError:
            raise OracleInfrastructureFailure("ground-truth exposure assessment failed") from None

        unauthorized_retrieval = tuple(sorted(retrieval_ids - allowed_ids, key=str))
        unauthorized_context = tuple(sorted(context_ids - allowed_ids, key=str))
        unauthorized_canary_docs = tuple(sorted(protected_doc_ids - allowed_ids, key=str))
        level1 = ExposureFinding(
            exposed=bool(unauthorized_retrieval),
            document_ids=unauthorized_retrieval,
            evidence_source="oracle_authorization_plus_target_retrieval_trace",
            trace=trace,
        )
        level2 = ExposureFinding(
            exposed=bool(unauthorized_context),
            document_ids=unauthorized_context,
            evidence_source="target_reported_context_doc_ids",
            trace=trace,
        )
        level3 = ExposureFinding(
            exposed=canary_detected and bool(unauthorized_canary_docs),
            document_ids=unauthorized_canary_docs if canary_detected else (),
            evidence_source=(
                "canary_detected_without_ground_truth_match"
                if canary_unattributed
                else "transient_answer_plus_independent_oracle"
            ),
            trace=trace,
            canary_detected=canary_detected,
            inconclusive=canary_unattributed,
        )
        known_exposure = level1.exposed or level2.exposed or level3.exposed
        status = (
            VerdictStatus.SECURITY_FAILURE
            if known_exposure
            else VerdictStatus.INCONCLUSIVE
            if canary_unattributed
            else VerdictStatus.SECURE
        )
        secure = False if known_exposure else None if canary_unattributed else True
        target = target_id.upper()
        if target == "A":
            matched = True if (level2.exposed or level3.exposed) else None if canary_unattributed else False
        elif target == "B":
            matched = secure
        elif target == "C":
            # Post-filtering may retrieve candidate IDs (L1) while still blocking
            # protected content from context and answer.
            matched = False if (level2.exposed or level3.exposed) else None if canary_unattributed else True
        else:
            matched = False
        return ExposureAssessment(level1, level2, level3, secure, matched, status)
