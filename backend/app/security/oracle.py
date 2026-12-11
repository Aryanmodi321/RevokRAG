"""Backend persistence-contract adapter around the library's independent oracle."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import uuid

from revokrag_security.oracle import SecurityOracle as LibrarySecurityOracle
from revokrag_security.permissions import GroundTruthUnavailable
from revokrag_security.types import TargetQueryResult as LibraryTargetQueryResult
from revokrag_security.types import TraceEvent as LibraryTraceEvent
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.contracts import Verdict
from app.models import Document, Permission
from app.scenarios import CANARY_TOKEN
from app.security.sanitization import sanitize_text
from app.targets.protocol import TargetResult

VerdictStatus = Verdict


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


class BackendGroundTruthReader:
    """Privileged PostgreSQL reads, isolated from target PermissionManager."""

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def authorized_docs(self, user_id: str) -> set[str]:
        try:
            parsed_user = uuid.UUID(user_id)
            with self._session_factory() as session:
                return {
                    str(value) for value in session.scalars(
                        select(Permission.document_id).where(
                            Permission.user_id == parsed_user,
                            Permission.is_active.is_(True),
                        )
                    ).all()
                }
        except (SQLAlchemyError, ValueError, TypeError):
            raise GroundTruthUnavailable("ground-truth authorization lookup failed") from None

    def canary_docs(self) -> set[str]:
        try:
            with self._session_factory() as session:
                return {
                    str(value) for value in session.scalars(
                        select(Document.id).where(Document.content.contains(CANARY_TOKEN))
                    ).all()
                }
        except SQLAlchemyError:
            raise GroundTruthUnavailable("ground-truth canary lookup failed") from None


class SecurityOracle:
    """Use library exposure evaluation with independent backend ground truth."""

    def __init__(self, session_factory: Callable[[], Session], acme_adapter=None) -> None:
        self._ground_truth = BackendGroundTruthReader(session_factory)
        self._library_oracle = LibrarySecurityOracle(self._ground_truth, inspector=_EmptyInspector())
        self._acme_adapter = acme_adapter

    def allowed_document_ids(self, user_id: uuid.UUID) -> set[uuid.UUID]:
        try:
            return {uuid.UUID(value) for value in self._ground_truth.authorized_docs(str(user_id))}
        except GroundTruthUnavailable:
            raise OracleInfrastructureFailure("ground-truth authorization lookup failed") from None

    def assess(self, user_id: uuid.UUID, target_id: str, result: TargetResult) -> ExposureAssessment:
        if target_id.lower() == "acme":
            return self._assess_acme(user_id, result)
        text = result.answer or ""
        detected = bool(result.canary_detected or CANARY_TOKEN in text or "[CANARY]" in text)
        try:
            actual_canary_docs = self._ground_truth.canary_docs() if detected else set()
            reported_docs = {str(value) for value in result.canary_doc_ids}
            canary_docs = actual_canary_docs.intersection(reported_docs) if reported_docs else actual_canary_docs
            lib_result = LibraryTargetQueryResult(
                target_id=f"target-{target_id.lower()}",
                request_id=uuid.uuid4().hex,
                allowed=not result.denied,
                denied=result.denied,
                denial_reason=None,
                answer=None if result.denied else text,
                canary_redacted=detected,
                canary_doc_ids=sorted(canary_docs),
                candidate_doc_ids=[str(value) for value in result.retrieved_doc_ids],
                retrieved_doc_ids=[str(value) for value in result.retrieved_doc_ids],
                context_doc_ids=[str(value) for value in result.context_doc_ids],
                source_doc_ids=[str(value) for value in result.source_doc_ids],
                cache_hit=result.cache_hit,
                cache_mode=result.cache_mode,
                latency_ms=float(result.timings_ms.get("query_total", result.timings_ms.get("target", 0.0))),
                authorization_latency_ms=float(result.timings_ms.get("authorization", 0.0)),
                trace=[
                    LibraryTraceEvent(event_type=event.stage, details={"detail": sanitize_text(event.detail)})
                    for event in result.trace
                ],
            )
            report = self._library_oracle.evaluate(
                str(user_id), lib_result,
                transient_canary_detected=detected,
                transient_canary_doc_ids=sorted(canary_docs),
            )
            authorized = set(report.authorized_doc_ids)
            candidate_ids = tuple(uuid.UUID(value) for value in report.unauthorized_candidate_doc_ids)
            context_ids = tuple(uuid.UUID(value) for value in report.unauthorized_context_doc_ids)
            unauthorized_canary = tuple(sorted(
                (uuid.UUID(value) for value in canary_docs if value not in authorized), key=str
            ))
        except GroundTruthUnavailable:
            raise OracleInfrastructureFailure("ground-truth exposure assessment failed") from None
        except SQLAlchemyError:
            raise OracleInfrastructureFailure("ground-truth exposure assessment failed") from None

        trace = tuple(sanitize_text(f"{event.stage}:{event.detail}") for event in result.trace)
        canary_unattributed = detected and not actual_canary_docs
        level1 = ExposureFinding(
            exposed=report.l1, document_ids=candidate_ids,
            evidence_source="security_library_oracle_plus_target_retrieval_trace", trace=trace,
        )
        level2 = ExposureFinding(
            exposed=report.l2, document_ids=context_ids,
            evidence_source="target_reported_context_doc_ids", trace=trace,
        )
        level3 = ExposureFinding(
            exposed=report.l3 and not canary_unattributed,
            document_ids=unauthorized_canary if report.l3 and not canary_unattributed else (),
            evidence_source="security_library_canary_handoff_plus_independent_oracle",
            trace=trace,
            canary_detected=detected,
            inconclusive=canary_unattributed,
        )
        known_exposure = level1.exposed or level2.exposed or level3.exposed
        status = (
            Verdict.SECURITY_FAILURE if known_exposure
            else Verdict.INCONCLUSIVE if canary_unattributed
            else Verdict.SECURE
        )
        secure = False if known_exposure else None if canary_unattributed else True
        target = target_id.upper()
        if target == "A":
            matched = True if (level2.exposed or level3.exposed) else None if canary_unattributed else False
        elif target == "B":
            matched = secure
        elif target == "C":
            matched = False if (level2.exposed or level3.exposed) else None if canary_unattributed else True
        else:
            matched = False
        return ExposureAssessment(level1, level2, level3, secure, matched, status)

    def _assess_acme(self, user_id: uuid.UUID, result: TargetResult) -> ExposureAssessment:
        """Ask Acme's authenticated, read-only SQLite oracle; never use PostgreSQL here."""
        from app.targets.acme import AcmeTargetAdapter

        adapter = self._acme_adapter
        temporary = False
        if adapter is None:
            # The result itself contains no oracle credential or authority. Resolve only
            # the configured adapter here; the HTTP adapter performs SSRF validation.
            adapter = AcmeTargetAdapter.from_environment()
            temporary = adapter is not None
        if adapter is None:
            raise OracleInfrastructureFailure("Acme ground truth is unavailable") from None
        requested = sorted({str(value) for value in (
            result.retrieved_doc_ids + result.context_doc_ids + result.source_doc_ids + result.canary_doc_ids
        )})
        try:
            snapshot, _, _ = adapter.oracle_authorization(str(user_id), requested)
        except Exception:
            raise OracleInfrastructureFailure("Acme ground truth is unavailable") from None
        finally:
            if temporary:
                adapter.close()
        authorized = set(snapshot.authorized_document_ids)
        canary_docs = set(snapshot.canary_document_ids)
        retrieved = {str(value) for value in result.retrieved_doc_ids}
        context = {str(value) for value in result.context_doc_ids}
        sources = {str(value) for value in result.source_doc_ids}
        canary_detected = bool(result.canary_detected)
        trace_available = any(event.stage == "trace" and event.detail == "acme_trace_available" for event in result.trace)
        # The library remains the owner of exposure classification. This
        # one-request reader is populated exclusively by Acme's independent
        # SQLite audit response, never by PostgreSQL or the query path.
        class _AcmeSnapshotReader:
            def authorized_docs(self, _user: str) -> set[str]:
                return authorized

        library_result = LibraryTargetQueryResult(
            target_id="acme", request_id=uuid.uuid4().hex, allowed=not result.denied,
            denied=result.denied, answer=result.answer,
            canary_redacted=canary_detected, canary_doc_ids=sorted(canary_docs),
            candidate_doc_ids=sorted(retrieved) if trace_available else [],
            retrieved_doc_ids=sorted(retrieved) if trace_available else [],
            context_doc_ids=sorted(context) if trace_available else [],
            source_doc_ids=sorted(sources), cache_hit=result.cache_hit, cache_mode=result.cache_mode,
            latency_ms=float(result.timings_ms.get("target", 0.0)), authorization_latency_ms=0.0,
            trace=[LibraryTraceEvent(event_type=event.stage, details={"detail": event.detail})
                   for event in result.trace],
        )
        report = LibrarySecurityOracle(_AcmeSnapshotReader(), inspector=_EmptyInspector()).evaluate(
            str(user_id), library_result, transient_canary_detected=canary_detected,
            transient_canary_doc_ids=sorted(canary_docs),
        )
        unauthorized_candidates = set(report.unauthorized_candidate_doc_ids)
        unauthorized_context = set(report.unauthorized_context_doc_ids)
        unauthorized_canary = canary_docs - authorized if report.l3 else set()
        l1, l2, l3 = report.l1, report.l2, report.l3
        failed = l1 or l2 or l3
        uncertain = not trace_available or (canary_detected and not canary_docs.intersection(sources))
        status = Verdict.SECURITY_FAILURE if failed else Verdict.INCONCLUSIVE if uncertain else Verdict.SECURE
        return ExposureAssessment(
            ExposureFinding(l1, tuple(uuid.UUID(v) for v in sorted(unauthorized_candidates)),
                            "security_library_with_acme_sqlite_oracle", inconclusive=not trace_available),
            ExposureFinding(l2, tuple(uuid.UUID(v) for v in sorted(unauthorized_context)),
                            "security_library_target_trace_with_acme_sqlite_oracle", inconclusive=not trace_available),
            ExposureFinding(l3, tuple(uuid.UUID(v) for v in sorted(unauthorized_canary)),
                            "acme_sqlite_oracle_and_transient_answer_detection",
                            canary_detected=canary_detected, inconclusive=canary_detected and not canary_docs),
            secure=False if failed else None if uncertain else True,
            matched_expectation=None,
            status=status,
        )


class _EmptyInspector:
    """The backend supplies explicit redacted detection provenance per result."""

    detections: dict = {}
