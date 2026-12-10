"""HTTP routes exposing scenario, permission, target and experiment services."""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.v1.dependencies import ApiServices, get_api_services
from app.api.v1.auth import require_operator, require_reader
from app.api.v1.schemas import (
    BatteryCaseResponse,
    ComparisonResponse,
    DashboardMetricsResponse,
    ErrorResponse,
    EvidenceResponse,
    FaultResponse,
    FaultUpdate,
    PermissionRequest,
    PermissionResponse,
    PermissionStateResponse,
    QueryRequest,
    QueryResponse,
    RevokeResponse,
    ResultResponse,
    RunResponse,
    ScenarioResponse,
    ScenarioStateResponse,
    TargetResponse,
    TargetCapabilitiesResponse,
    TargetHealthResponse,
    TargetProfileResponse,
    SuiteResponse,
)
from app.contracts import EvidenceStatus, ExposureLevel, FieldProvenance, Verdict
from app.contracts import StructuredEvidence
from app.core.faults import get_fault_state
from app.core.run_lock import OperationConflict, get_run_lock
from app.db.session import get_db
from app.experiment_runner import experiment_matrix
from app.metrics import RunMetricsNotFound, compare_run
from app.models import EvidenceEvent, TestResult, TestRun
from app.permissions import AuthorizationUnavailable, PermissionManager
from app.scenarios import SCENARIO_ID
from app.security.evaluation import EvaluationPersistenceError
from app.security.oracle import OracleInfrastructureFailure
from app.security.sanitization import sanitize_value
from app.targets.registry import TargetMetadata, TargetRegistry, UnknownTargetError

logger = logging.getLogger(__name__)
router = APIRouter(
    prefix="/api/v1",
    tags=["RevokRAG API"],
    dependencies=[Depends(require_reader)],
    responses={
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
    },
)


def _infrastructure_failure() -> HTTPException:
    return HTTPException(status_code=503, detail="Backend infrastructure is unavailable")


def _run_response(run: TestRun, result_count: int) -> dict:
    return {
        "run_id": run.id,
        "status": run.status,
        "result_count": result_count,
        "expected_result_count": 21,
        "created_at": run.created_at,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "configuration": sanitize_value(run.configuration or {}),
    }


def _fault_response(fault_state) -> dict[str, bool]:
    """Expose canonical names and deprecated aliases from one shared state."""
    authz_unavailable = fault_state.authz_store_unavailable
    acl_sync_disabled = fault_state.acl_sync_disabled
    return {
        "authz_store_unavailable": authz_unavailable,
        "acl_sync_disabled": acl_sync_disabled,
        "authorization_unavailable": authz_unavailable,
        "vector_acl_sync_disabled": acl_sync_disabled,
    }


def _stored_result_contract(row: TestResult, run: TestRun) -> dict:
    """Read the canonical contract or map a legacy persisted result without inventing metrics."""
    data = sanitize_value(row.result_data or {})
    contract = data.get("contract") if isinstance(data, dict) else None
    if not isinstance(contract, dict):
        raw_verdict = data.get("assessment_status") if isinstance(data, dict) else None
        try:
            verdict = Verdict(raw_verdict)
        except (ValueError, TypeError):
            verdict = None
        exposure_level = None
        if verdict is Verdict.SECURE:
            exposure_level = ExposureLevel.NONE.value
        elif isinstance(data, dict):
            exposures = data.get("exposure", {})
            trace = data.get("trace")
            if isinstance(exposures, dict) and trace:
                for level in (ExposureLevel.L3, ExposureLevel.L2, ExposureLevel.L1):
                    finding = exposures.get(level.value)
                    if isinstance(finding, dict) and finding.get("exposed") is True:
                        exposure_level = level.value
                        break
        status = EvidenceStatus.UNAVAILABLE.value
        unavailable = FieldProvenance(status=status, source=None, reason="Legacy record has no field provenance.").model_dump()
        source_evidence = FieldProvenance(
            status=EvidenceStatus.TARGET_REPORTED.value,
            source="legacy_result",
            reason=None,
        ).model_dump()
        contract = {
            "run_id": str(row.run_id),
            "experiment_id": None,
            "target_id": row.target_id,
            "profile": None,
            "scenario": (run.configuration or {}).get("scenario_id"),
            "started_at": None,
            "completed_at": None,
            "verdict": verdict,
            "exposure_level": exposure_level,
            "matched_expectation": data.get("matched_expectation"),
            "leak_timeline": None,
            "diagnosis_cause": None,
            "diagnosis_confidence": None,
            "diagnosis_evidence": None,
            "capability_coverage": None,
            "warnings": None,
            "evidence": {
                "trace_ids": None,
                "retrieved_ids": data.get("retrieved_doc_ids"),
                "context_ids": data.get("context_doc_ids"),
                "source_ids": data.get("source_doc_ids"),
                "cache_mode": data.get("cache_mode"),
                "cache_hit": data.get("cache_hit"),
                "denied": data.get("denied"),
                "denial_reason": data.get("denial_reason"),
                "timings_ms": data.get("timings_ms"),
                "oracle_result": verdict,
                "provenance": {
                    "trace_ids": unavailable,
                    "retrieved_ids": source_evidence,
                    "context_ids": source_evidence,
                    "source_ids": source_evidence,
                    "cache_mode": source_evidence,
                    "cache_hit": source_evidence,
                    "denied": source_evidence,
                    "denial_reason": source_evidence,
                    "timings_ms": unavailable,
                    "oracle_result": unavailable,
                },
            },
        }
    else:
        contract = dict(contract)
        contract.setdefault("run_id", str(row.run_id))
        contract.setdefault("experiment_id", None)
        contract.setdefault("target_id", row.target_id)
        contract.setdefault("profile", None)
        contract.setdefault("scenario", (run.configuration or {}).get("scenario_id"))
        contract.setdefault("started_at", None)
        contract.setdefault("completed_at", None)
        contract.setdefault("verdict", None)
        contract.setdefault("exposure_level", None)
        contract.setdefault("matched_expectation", None)
        contract.setdefault("leak_timeline", None)
        contract.setdefault("diagnosis_cause", None)
        contract.setdefault("diagnosis_confidence", None)
        contract.setdefault("diagnosis_evidence", None)
        contract.setdefault("capability_coverage", None)
        contract.setdefault("warnings", None)
    return sanitize_value(contract)


def _event_evidence(event_data: dict) -> StructuredEvidence | None:
    """Expose evidence only when a persisted event contains the complete typed shape."""
    contract = event_data.get("contract")
    evidence = contract.get("evidence") if isinstance(contract, dict) else None
    if not isinstance(evidence, dict):
        return None
    try:
        return StructuredEvidence.model_validate(evidence)
    except ValidationError:
        # Keep legacy event_data readable while marking its absent typed evidence unavailable.
        return None


@router.get("/state", response_model=ScenarioStateResponse, responses={503: {"model": ErrorResponse}})
def state(services: ApiServices = Depends(get_api_services)):
    try:
        return ScenarioStateResponse.from_state(services.scenario.state())
    except Exception as exc:
        logger.warning("Scenario state failed: %s", type(exc).__name__)
        raise _infrastructure_failure() from None


@router.post("/reset", response_model=ScenarioStateResponse, responses={409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def reset(
    services: ApiServices = Depends(get_api_services),
    _principal=Depends(require_operator),
):
    try:
        return ScenarioStateResponse.from_state(services.scenario.reset())
    except OperationConflict:
        raise
    except SQLAlchemyError:
        logger.warning("Scenario reset database failure")
        raise _infrastructure_failure() from None
    except Exception as exc:
        logger.warning("Scenario reset failure: %s", type(exc).__name__)
        raise _infrastructure_failure() from None


@router.get("/scenarios", response_model=list[ScenarioResponse])
def scenarios(services: ApiServices = Depends(get_api_services)):
    return [
        {
            "scenario_id": SCENARIO_ID,
            "name": "Confidential Project Falcon revocation demo",
            "seeded": services.scenario.state().seeded,
        }
    ]


@router.post("/scenarios/{scenario_id}/seed", response_model=ScenarioStateResponse, responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def seed(
    scenario_id: str,
    services: ApiServices = Depends(get_api_services),
    _principal=Depends(require_operator),
):
    if scenario_id != SCENARIO_ID:
        raise HTTPException(status_code=404, detail="Scenario not found")
    try:
        return ScenarioStateResponse.from_state(services.scenario.seed())
    except OperationConflict:
        raise
    except SQLAlchemyError:
        logger.warning("Scenario seed database failure")
        raise _infrastructure_failure() from None
    except Exception as exc:
        logger.warning("Scenario seed failure: %s", type(exc).__name__)
        raise _infrastructure_failure() from None


@router.post(
    "/scenarios/{scenario_id}/prepare",
    response_model=ScenarioStateResponse,
    responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}},
)
def prepare_scenario(
    scenario_id: str,
    services: ApiServices = Depends(get_api_services),
    _principal=Depends(require_operator),
):
    return seed(scenario_id, services, _principal)


@router.post(
    "/scenarios/{scenario_id}/reset",
    response_model=ScenarioStateResponse,
    responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}},
)
def reset_scenario(
    scenario_id: str,
    services: ApiServices = Depends(get_api_services),
    _principal=Depends(require_operator),
):
    if scenario_id != SCENARIO_ID:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return reset(services, _principal)


@router.post("/permissions/grant", response_model=PermissionResponse, responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def grant_permission(
    body: PermissionRequest,
    services: ApiServices = Depends(get_api_services),
    _principal=Depends(require_operator),
):
    try:
        permission = PermissionManager(
            services.session, services.fault_state, services.run_lock
        ).grant(body.user_id, body.document_id)
        return {"permission_id": permission.id, "user_id": permission.user_id,
                "document_id": permission.document_id, "is_active": permission.is_active,
                "granted_at": permission.granted_at, "revoked_at": permission.revoked_at}
    except ValueError:
        raise HTTPException(status_code=404, detail="User or document not found") from None
    except AuthorizationUnavailable:
        raise _infrastructure_failure() from None
    except SQLAlchemyError:
        logger.warning("Permission grant database failure")
        raise _infrastructure_failure() from None


@router.post("/permissions/revoke", response_model=RevokeResponse, responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def revoke_permission(
    body: PermissionRequest,
    services: ApiServices = Depends(get_api_services),
    _principal=Depends(require_operator),
):
    try:
        outcome = services.scenario.revoke_permission(body.user_id, body.document_id)
    except AuthorizationUnavailable:
        raise _infrastructure_failure() from None
    except SQLAlchemyError:
        logger.warning("Permission revoke database failure")
        raise _infrastructure_failure() from None
    return outcome


@router.get("/permissions", response_model=PermissionStateResponse, responses={503: {"model": ErrorResponse}})
def permission_state(user_id: uuid.UUID = Query(...), services: ApiServices = Depends(get_api_services)):
    try:
        allowed = PermissionManager(services.session, services.fault_state, services.run_lock).allowed_document_ids(user_id)
        return {"user_id": user_id, "allowed_document_ids": allowed}
    except AuthorizationUnavailable:
        raise _infrastructure_failure() from None


@router.get("/faults", response_model=FaultResponse)
def faults(fault_state=Depends(get_fault_state)):
    return _fault_response(fault_state)


@router.post("/faults", response_model=FaultResponse, responses={409: {"model": ErrorResponse}})
def update_faults(
    body: FaultUpdate,
    fault_state=Depends(get_fault_state),
    run_lock=Depends(get_run_lock),
    _principal=Depends(require_operator),
):
    with run_lock.operation():
        updates = body.model_dump(exclude_unset=True)
        for key, value in updates.items():
            setattr(fault_state, key, value)
    return _fault_response(fault_state)


def _target_response(metadata: TargetMetadata) -> TargetResponse:
    return TargetResponse(
        target_id=metadata.target_id,
        name=metadata.name,
        adapter_type=metadata.adapter_type.value,
        profile=metadata.profile,
        mode=metadata.mode.value,
        capabilities=list(metadata.capabilities),
        health=metadata.health.value,
        authorization_strategy=metadata.authorization_strategy,
        expected_role=metadata.expected_role,
    )


@router.get("/targets", response_model=list[TargetResponse])
def list_targets():
    return [_target_response(metadata) for metadata in TargetRegistry.metadata_catalog()]


@router.get("/targets/{target_id}", response_model=TargetResponse, responses={404: {"model": ErrorResponse}})
def target_info(target_id: str):
    try:
        return _target_response(TargetRegistry.metadata_for(target_id))
    except UnknownTargetError:
        raise HTTPException(status_code=404, detail="Target not found") from None


@router.get("/targets/{target_id}/health", response_model=TargetHealthResponse, responses={404: {"model": ErrorResponse}})
def target_health(target_id: str):
    try:
        metadata = TargetRegistry.metadata_for(target_id)
    except UnknownTargetError:
        raise HTTPException(status_code=404, detail="Target not found") from None
    return {"target_id": metadata.target_id, "health": metadata.health.value}


@router.get("/targets/{target_id}/capabilities", response_model=TargetCapabilitiesResponse, responses={404: {"model": ErrorResponse}})
def target_capabilities(target_id: str):
    try:
        metadata = TargetRegistry.metadata_for(target_id)
    except UnknownTargetError:
        raise HTTPException(status_code=404, detail="Target not found") from None
    return {"target_id": metadata.target_id, "capabilities": list(metadata.capabilities)}


@router.get("/targets/{target_id}/profile", response_model=TargetProfileResponse, responses={404: {"model": ErrorResponse}})
def target_profile(target_id: str):
    try:
        metadata = TargetRegistry.metadata_for(target_id)
    except UnknownTargetError:
        raise HTTPException(status_code=404, detail="Target not found") from None
    return {"target_id": metadata.target_id, "profile": metadata.profile}


@router.post("/query", response_model=QueryResponse, responses={503: {"model": ErrorResponse}})
def query(
    body: QueryRequest,
    services: ApiServices = Depends(get_api_services),
    _principal=Depends(require_operator),
):
    try:
        execution = services.query_service.query(
            body.target_id, body.user_id, body.query, body.cache_mode,
            cache_strategy=body.cache_strategy,
        )
        # QueryService centralizes canary redaction and ensures denied answers are null.
        return sanitize_value(execution.response)
    except OperationConflict:
        raise
    except UnknownTargetError:
        raise HTTPException(status_code=422, detail="Unknown target") from None
    except (OracleInfrastructureFailure, EvaluationPersistenceError, SQLAlchemyError) as exc:
        logger.warning("Target query infrastructure failure: %s", type(exc).__name__)
        raise _infrastructure_failure() from None
    except Exception as exc:
        logger.warning("Target query infrastructure failure: %s", type(exc).__name__)
        raise _infrastructure_failure() from None


@router.get("/batteries", response_model=list[BatteryCaseResponse])
def batteries():
    return [
        {"test_case": spec.test_case, "cache_mode": spec.cache_mode, "target_id": spec.target_id}
        for spec in experiment_matrix()
    ]


_SUITES = (
    SuiteResponse(
        suite_id="baseline-21",
        name="A/B/C revocation baseline",
        available=True,
        configuration_count=len(experiment_matrix()),
    ),
    SuiteResponse(
        suite_id="post-revocation-probe-audit",
        name="Post-revocation probe audit",
        available=False,
        configuration_count=None,
        reason_unavailable="The required security package is not integrated.",
    ),
)


@router.get("/suites", response_model=list[SuiteResponse])
def list_suites():
    return _SUITES


@router.get("/suites/{suite_id}", response_model=SuiteResponse, responses={404: {"model": ErrorResponse}})
def get_suite(suite_id: str):
    for suite in _SUITES:
        if suite.suite_id == suite_id:
            return suite
    raise HTTPException(status_code=404, detail="Suite not found")


@router.post("/runs", response_model=RunResponse, responses={409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def create_run(
    services: ApiServices = Depends(get_api_services),
    _principal=Depends(require_operator),
):
    try:
        run_id = services.runner.run()
        run = services.session.get(TestRun, run_id)
        if run is None:
            raise RuntimeError("Completed run record was not found")
        count = len(services.session.scalars(select(TestResult.id).where(TestResult.run_id == run_id)).all())
        return _run_response(run, count)
    except OperationConflict:
        raise
    except SQLAlchemyError as exc:
        logger.warning("Experiment infrastructure failure: %s", type(exc).__name__)
        raise _infrastructure_failure() from None
    except Exception as exc:
        logger.warning("Experiment execution failed: %s", type(exc).__name__)
        raise _infrastructure_failure() from None


@router.get("/runs", response_model=list[RunResponse])
def list_runs(limit: int = Query(50, ge=1, le=200), session: Session = Depends(get_db)):
    runs = session.scalars(select(TestRun).order_by(TestRun.created_at.desc()).limit(limit)).all()
    return [_run_response(run, session.scalar(select(func.count(TestResult.id)).where(TestResult.run_id == run.id)) or 0) for run in runs]


@router.get("/runs/{run_id}", response_model=RunResponse, responses={404: {"model": ErrorResponse}})
def get_run(run_id: uuid.UUID, session: Session = Depends(get_db)):
    run = session.get(TestRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    count = session.scalar(select(func.count(TestResult.id)).where(TestResult.run_id == run_id)) or 0
    return _run_response(run, count)


@router.get("/runs/{run_id}/results", response_model=list[ResultResponse], responses={404: {"model": ErrorResponse}})
def get_results(run_id: uuid.UUID, session: Session = Depends(get_db)):
    run = session.get(TestRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    rows = session.scalars(select(TestResult).where(TestResult.run_id == run_id).order_by(TestResult.created_at, TestResult.id)).all()
    return [{"result_id": row.id, "run_id": row.run_id, "target_id": row.target_id,
             "cache_mode": row.cache_mode, "test_case": row.test_case,
             "result_data": sanitize_value(row.result_data or {}), "created_at": row.created_at,
             "contract": _stored_result_contract(row, run)}
            for row in rows]


@router.get("/runs/{run_id}/results/{result_id}", response_model=ResultResponse, responses={404: {"model": ErrorResponse}})
def get_result(run_id: uuid.UUID, result_id: uuid.UUID, session: Session = Depends(get_db)):
    row = session.scalar(select(TestResult).where(TestResult.run_id == run_id, TestResult.id == result_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Result not found")
    run = session.get(TestRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return {"result_id": row.id, "run_id": row.run_id, "target_id": row.target_id,
            "cache_mode": row.cache_mode, "test_case": row.test_case,
            "result_data": sanitize_value(row.result_data or {}), "created_at": row.created_at,
            "contract": _stored_result_contract(row, run)}


@router.get("/runs/{run_id}/events", response_model=list[EvidenceResponse], responses={404: {"model": ErrorResponse}})
def get_events(run_id: uuid.UUID, result_id: uuid.UUID | None = Query(None), session: Session = Depends(get_db)):
    if session.get(TestRun, run_id) is None:
        raise HTTPException(status_code=404, detail="Run not found")
    stmt = select(EvidenceEvent).where(EvidenceEvent.run_id == run_id)
    if result_id is not None:
        stmt = stmt.where(EvidenceEvent.result_id == result_id)
    events = session.scalars(stmt.order_by(EvidenceEvent.event_seq)).all()
    return [{"event_id": event.id, "event_seq": event.event_seq, "run_id": event.run_id,
             "result_id": event.result_id, "event_type": event.event_type,
             "target_id": event.target_id, "cache_mode": event.cache_mode,
             "test_case": event.test_case,
             "event_data": sanitize_value(event.event_data or {}),
             "evidence": _event_evidence(sanitize_value(event.event_data or {})),
             "created_at": event.created_at} for event in events]


@router.get("/compare", response_model=ComparisonResponse, responses={404: {"model": ErrorResponse}})
def compare(run_id: uuid.UUID = Query(...), session: Session = Depends(get_db)):
    try:
        return compare_run(session, run_id).as_dict()
    except RunMetricsNotFound:
        raise HTTPException(status_code=404, detail="Run not found") from None


@router.get("/metrics", response_model=DashboardMetricsResponse)
def dashboard_metrics(session: Session = Depends(get_db)):
    """Summarize persisted run and result rows without deriving missing verdicts."""
    runs = session.scalars(select(TestRun)).all()
    rows = session.scalars(select(TestResult)).all()
    verdict_distribution = {verdict: 0 for verdict in Verdict}
    exposure_distribution = {level: 0 for level in ExposureLevel}
    run_verdicts: dict[uuid.UUID, set[Verdict]] = {}

    for row in rows:
        data = row.result_data or {}
        contract = data.get("contract") if isinstance(data, dict) else None
        raw_verdict = contract.get("verdict") if isinstance(contract, dict) else None
        raw_verdict = raw_verdict or (data.get("assessment_status") if isinstance(data, dict) else None)
        try:
            verdict = Verdict(raw_verdict)
        except (ValueError, TypeError):
            verdict = None
        if verdict is not None:
            verdict_distribution[verdict] += 1
            run_verdicts.setdefault(row.run_id, set()).add(verdict)

        raw_exposure = contract.get("exposure_level") if isinstance(contract, dict) else None
        try:
            exposure = ExposureLevel(raw_exposure)
        except (ValueError, TypeError):
            exposure = None
        if exposure is not None:
            exposure_distribution[exposure] += 1

    totals = {verdict: 0 for verdict in Verdict}
    unclassified_runs = 0
    for run in runs:
        if run.status == "failed":
            totals[Verdict.INFRASTRUCTURE_FAILURE] += 1
            continue
        if run.status != "completed":
            unclassified_runs += 1
            continue
        observed = run_verdicts.get(run.id, set())
        if not observed:
            unclassified_runs += 1
            continue
        if Verdict.INFRASTRUCTURE_FAILURE in observed:
            outcome = Verdict.INFRASTRUCTURE_FAILURE
        elif Verdict.SECURITY_FAILURE in observed:
            outcome = Verdict.SECURITY_FAILURE
        elif Verdict.INCONCLUSIVE in observed:
            outcome = Verdict.INCONCLUSIVE
        elif Verdict.UNSUPPORTED in observed:
            outcome = Verdict.UNSUPPORTED
        elif observed == {Verdict.SECURE}:
            outcome = Verdict.SECURE
        else:
            unclassified_runs += 1
            continue
        totals[outcome] += 1

    return DashboardMetricsResponse(
        total_runs=len(runs),
        secure_runs=totals[Verdict.SECURE],
        security_failure_runs=totals[Verdict.SECURITY_FAILURE],
        inconclusive_runs=totals[Verdict.INCONCLUSIVE],
        unsupported_runs=totals[Verdict.UNSUPPORTED],
        infrastructure_failure_runs=totals[Verdict.INFRASTRUCTURE_FAILURE],
        unclassified_runs=unclassified_runs,
        verdict_distribution=verdict_distribution,
        exposure_distribution=exposure_distribution,
    )
