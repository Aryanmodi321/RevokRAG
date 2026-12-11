"""HTTP routes exposing scenario, permission, target and experiment services."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.v1.dependencies import ApiServices, get_api_services
from app.api.v1.auth import ApiPrincipal, require_operator, require_reader
from app.api.v1.schemas import (
    BatteryCaseResponse,
    AcmeLifecycleResponse,
    AcmeFaultUpdate,
    AcmeFaultResponse,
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
    ProbeAuditRequest,
    ProbeAuditStartResponse,
    ProbeAuditResultResponse,
    ProbeAuditMetricsResponse,
    AcmeProfilesResponse,
    SessionResponse,
)
from app.core.config import get_settings
from app.targets.acme import ACME_PROFILES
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
from app.probe_audit import (ProbeConfigurationError, default_probe_expectation, execute_probe_audit,
                             get_probe_progress, mark_probe_active, persist_probe_result,
                             recover_incomplete_probe_runs, validate_probe_target)
from revokrag_security.probe.contract import RunRequest as LibraryProbeRequest
from revokrag_security.blackbox.scenario import build_scenario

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


@router.get("/targets/{target_id}/health", response_model=TargetHealthResponse, response_model_exclude_none=True,
            responses={404: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def target_health(target_id: str, services: ApiServices = Depends(get_api_services)):
    try:
        metadata = TargetRegistry.metadata_for(target_id)
    except UnknownTargetError:
        raise HTTPException(status_code=404, detail="Target not found") from None
    if metadata.target_id == "acme":
        try:
            parsed, _, _ = services.targets.get("acme").health()
            return {"target_id": "acme", "health": "healthy" if parsed.status == "ok" else "unhealthy",
                    "acl_sync": parsed.acl_sync}
        except Exception:
            return {"target_id": "acme", "health": "unhealthy"}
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


@router.post("/acme/scenarios/{scenario_id}/prepare", response_model=AcmeLifecycleResponse,
             responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def prepare_acme_scenario(scenario_id: str, services: ApiServices = Depends(get_api_services),
                          _principal=Depends(require_operator)):
    if scenario_id != SCENARIO_ID:
        raise HTTPException(status_code=404, detail="Scenario not found")
    adapter = services.targets.get_optional("acme")
    if adapter is None:
        raise _infrastructure_failure()
    try:
        with services.run_lock.operation():
            adapter.prepare_demo()
        return {"scenario_id": scenario_id, "completed": True}
    except OperationConflict:
        raise
    except Exception:
        raise _infrastructure_failure() from None


@router.post("/acme/scenarios/{scenario_id}/reset", response_model=AcmeLifecycleResponse,
             responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def reset_acme_scenario(scenario_id: str, services: ApiServices = Depends(get_api_services),
                        _principal=Depends(require_operator)):
    if scenario_id != SCENARIO_ID:
        raise HTTPException(status_code=404, detail="Scenario not found")
    adapter = services.targets.get_optional("acme")
    if adapter is None:
        raise _infrastructure_failure()
    try:
        with services.run_lock.operation():
            ack, _, _ = adapter.reset(scenario_id)
            if not ack.reset:
                raise RuntimeError("reset was not acknowledged")
        return {"scenario_id": scenario_id, "completed": True}
    except OperationConflict:
        raise
    except Exception:
        raise _infrastructure_failure() from None


@router.post("/acme/permissions/grant", responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def grant_acme_permission(body: PermissionRequest, services: ApiServices = Depends(get_api_services),
                          _principal=Depends(require_operator)):
    adapter = services.targets.get_optional("acme")
    if adapter is None:
        raise _infrastructure_failure()
    try:
        with services.run_lock.operation():
            adapter.grant(str(body.user_id), str(body.document_id))
        return {"ok": True, "target_id": "acme"}
    except OperationConflict:
        raise
    except Exception:
        raise _infrastructure_failure() from None


@router.post("/acme/permissions/revoke", responses={404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def revoke_acme_permission(body: PermissionRequest, services: ApiServices = Depends(get_api_services),
                           _principal=Depends(require_operator)):
    adapter = services.targets.get_optional("acme")
    if adapter is None:
        raise _infrastructure_failure()
    try:
        with services.run_lock.operation():
            adapter.revoke(str(body.user_id), str(body.document_id))
        return {"ok": True, "target_id": "acme"}
    except OperationConflict:
        raise
    except Exception:
        raise _infrastructure_failure() from None


@router.post("/acme/faults", response_model=AcmeFaultResponse,
             responses={409: {"model": ErrorResponse}, 503: {"model": ErrorResponse}})
def update_acme_fault(body: AcmeFaultUpdate, services: ApiServices = Depends(get_api_services),
                      _principal=Depends(require_operator)):
    adapter = services.targets.get_optional("acme")
    if adapter is None:
        raise _infrastructure_failure()
    try:
        with services.run_lock.operation():
            state, _, _ = adapter.set_authorization_outage(body.authz_store_unavailable)
            if state.permissions_db_down != body.authz_store_unavailable:
                raise RuntimeError("fault state was not acknowledged")
        return {"target_id": "acme", "authz_store_unavailable": state.permissions_db_down}
    except OperationConflict:
        raise
    except Exception:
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
        available=True,
        configuration_count=None,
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


_ACME_PROFILE_DESCRIPTIONS = {
    "stale-index": "Permissions copied into chunk metadata at ingestion and refreshed by a periodic reindex job.",
    "exact-cache": "Live permission check on retrieval, plus a per-user response cache keyed on the exact question.",
    "semantic-cache": "Live permission check on retrieval, plus a per-user cache that also serves similar questions.",
    "live-acl": "Permissions read from SQLite on every request, then a server-side vector filter. No cache.",
    "live-acl-revalidating-cache": "Semantic cache whose hits are re-checked against current permissions before serving.",
    "live-acl-last-known-fallback": "Live check, but serves the last permission set it read when the permission store is down.",
}


@router.get("/session", response_model=SessionResponse)
def session_role(principal: ApiPrincipal = Depends(require_reader)):
    """Report the role of the supplied token. Never returns the token."""
    return {"role": principal.role.value}


@router.get("/acme/profiles", response_model=AcmeProfilesResponse)
def acme_profiles():
    """Static catalog of Acme deployment profiles and which one is registered now.

    Only one profile runs at a time; switching means relaunching the Acme stack.
    """
    catalog = TargetRegistry.metadata_catalog()
    active = next((item.profile for item in catalog if item.target_id == "acme"), None)
    return {
        "registered": active is not None,
        "active_profile": active,
        "switch_instructions": ("Stop the Acme launcher and run "
                                "`python launch.py --profile <name> --traces` in revokrag-push-delta/realtarget. "
                                "The backend reads the new registration file on the next request."),
        "profiles": [
            {"profile": name, **config, "description": _ACME_PROFILE_DESCRIPTIONS.get(name, ""),
             "active": name == active}
            for name, config in ACME_PROFILES.items()
        ],
    }


def _probe_runs(session: Session):
    return [run for run in session.scalars(select(TestRun).order_by(TestRun.created_at.desc())).all()
            if (run.configuration or {}).get("suite_id") == "post-revocation-probe-audit"]


def _recover_probe_runs(services: ApiServices) -> None:
    try:
        with services.run_lock.operation():
            recover_incomplete_probe_runs(
                session=services.session, targets=services.targets,
                vector_store=services.vector_store, caches=services.caches,
                fault_state=services.fault_state,
            )
    except OperationConflict:
        # A live operation owns the shared scenario lock. Leave its run intact.
        return


def _probe_detail(run: TestRun, row: TestResult | None = None) -> dict:
    result = (row.result_data or {}).get("probe_result") if row is not None else None
    contract = (row.result_data or {}).get("contract", {}) if row is not None else {}
    configuration = run.configuration or {}
    safe_configuration = {key: configuration.get(key) for key in (
        "cache_mode", "cache_strategy", "window_s", "interval_s", "outage_check",
        "outage_window_s", "min_probes_per_kind", "expected", "expected_channel_class")
        if key in configuration}
    return {
        "run_id": run.id,
        "status": run.status,
        "suite_id": "post-revocation-probe-audit",
        "target_id": configuration.get("target_id", "unknown"),
        "profile": configuration.get("profile"),
        "mode": configuration.get("mode"),
        "configuration": safe_configuration,
        "progress": get_probe_progress(run.id) if run.status in {"pending", "running"} else None,
        "max_run_seconds": configuration.get("max_run_seconds"),
        "verdict": contract.get("verdict") or (Verdict.INFRASTRUCTURE_FAILURE if run.status == "failed" else None),
        "exposure_level": contract.get("exposure_level"),
        "matched_expectation": contract.get("matched_expectation"),
        "expected": configuration.get("expected"),
        "diagnosis_matched": (result or {}).get("diagnosis_matched"),
        "result_available": row is not None,
        "warnings": (result or {}).get("warnings", []),
        "result": sanitize_value(result),
        "created_at": run.created_at,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
    }


@router.post("/probe-audits", response_model=ProbeAuditStartResponse,
             responses={409: {"model": ErrorResponse}, 422: {"model": ErrorResponse},
                        503: {"model": ErrorResponse}})
def start_probe_audit(body: ProbeAuditRequest, services: ApiServices = Depends(get_api_services),
                      _principal=Depends(require_operator)):
    try:
        profile = validate_probe_target(services.targets, body.target_id, body.profile, body.mode,
                                        body.cache_mode)
    except ProbeConfigurationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except UnknownTargetError:
        raise HTTPException(status_code=422, detail="Target is not registered") from None

    expected, expected_channel = default_probe_expectation(body.target_id, profile, body.cache_mode)
    if body.expected is not None:
        expected, expected_channel = body.expected.value, None

    max_run_seconds = float(get_settings().revokrag_max_run_seconds)
    # The library waits up to 30 s for a re-grant to become visible before the outage phase.
    planned_s = body.window_s + ((body.outage_window_s + 30.0) if body.outage_check else 0.0)
    if planned_s >= max_run_seconds:
        raise HTTPException(status_code=422, detail="Requested windows exceed the run time limit")

    _recover_probe_runs(services)
    scenario = build_scenario()
    run_id = uuid.uuid4()
    probe_state = {
        "scenario_id": scenario.scenario_id,
        "document_ids": [str(uuid.uuid5(run_id, item["doc_id"])) for item in scenario.documents],
        "user_ids": sorted({str(uuid.uuid5(run_id, grant["user_id"])) for grant in scenario.grants}),
    }
    configuration = {
        "suite_id": "post-revocation-probe-audit", "target_id": body.target_id,
        "profile": profile, "mode": body.mode, "cache_mode": body.cache_mode or "none",
        "cache_strategy": body.cache_strategy, "window_s": body.window_s,
        "interval_s": body.interval_s, "outage_check": body.outage_check,
        "outage_window_s": body.outage_window_s,
        "min_probes_per_kind": body.min_probes_per_kind,
        "expected": expected, "expected_channel_class": expected_channel,
        "probe_state": probe_state,
        "acme_scenario_id": f"probe-{run_id.hex}",
        "max_run_seconds": max_run_seconds,
        "previous_faults": {
            "authz_store_unavailable": services.fault_state.authz_store_unavailable,
            "acl_sync_disabled": services.fault_state.acl_sync_disabled,
        },
    }
    run = TestRun(id=run_id, status="pending", configuration=configuration)
    services.session.add(run)
    try:
        services.session.commit()
    except SQLAlchemyError:
        services.session.rollback()
        raise _infrastructure_failure() from None

    try:
        with services.run_lock.battery():
            mark_probe_active(run.id, True)
            run.status = "running"
            run.started_at = datetime.now(timezone.utc)
            services.session.commit()
            request = LibraryProbeRequest(
                target_id=body.target_id, profile=profile, mode=body.mode,
                window_s=body.window_s, interval_s=body.interval_s,
                outage_check=body.outage_check, outage_window_s=body.outage_window_s,
                min_probes_per_kind=body.min_probes_per_kind, run_id=str(run.id),
                expected=expected, expected_channel_class=expected_channel,
            )
            result, adapter = execute_probe_audit(
                targets=services.targets, query_service=services.query_service,
                session=services.session, vector_store=services.vector_store,
                caches=services.caches, fault_state=services.fault_state,
                run_request=request, cache_mode=body.cache_mode,
                cache_strategy=body.cache_strategy, run_id=run.id, scenario=scenario,
                max_run_seconds=max_run_seconds,
            )
            row = persist_probe_result(services.session, run, result, adapter)
            run.status = "failed" if adapter.cleanup_ok is False else "completed"
            run.finished_at = datetime.now(timezone.utc)
            services.session.commit()
            mark_probe_active(run.id, False)
            return _probe_detail(run, row)
    except OperationConflict:
        mark_probe_active(run.id, False)
        services.session.rollback()
        run = services.session.get(TestRun, run.id)
        if run is not None:
            run.status = "failed"
            run.finished_at = datetime.now(timezone.utc)
            services.session.add(EvidenceEvent(
                run_id=run.id, event_type="probe_lock_conflict", target_id=body.target_id,
                cache_mode=body.cache_mode or "none", test_case="post_revocation_probe_audit",
                event_data={"reason": "execution lock is busy"},
            ))
            services.session.commit()
        raise HTTPException(status_code=409, detail="Another scenario or audit is running") from None
    except HTTPException:
        mark_probe_active(run.id, False)
        raise
    except Exception as exc:
        mark_probe_active(run.id, False)
        services.session.rollback()
        failed_run = services.session.get(TestRun, run.id)
        if failed_run is not None:
            failed_run.status = "failed"
            failed_run.finished_at = datetime.now(timezone.utc)
            services.session.add(EvidenceEvent(
                run_id=failed_run.id, event_type="probe_execution_failure", target_id=body.target_id,
                cache_mode=body.cache_mode or "none", test_case="post_revocation_probe_audit",
                event_data={"reason": type(exc).__name__},
            ))
            try:
                services.session.commit()
            except SQLAlchemyError:
                services.session.rollback()
        logger.warning("Probe audit failed (%s)", type(exc).__name__)
        raise _infrastructure_failure() from None


@router.get("/probe-audits", response_model=list[ProbeAuditStartResponse])
def list_probe_audits(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                      services: ApiServices = Depends(get_api_services)):
    _recover_probe_runs(services)
    session = services.session
    runs = _probe_runs(session)[offset:offset + limit]
    output = []
    for run in runs:
        row = session.scalar(select(TestResult).where(TestResult.run_id == run.id).order_by(TestResult.created_at.desc()))
        output.append(_probe_detail(run, row))
    return output


@router.get("/probe-audits/metrics", response_model=ProbeAuditMetricsResponse)
def probe_audit_metrics(services: ApiServices = Depends(get_api_services)):
    _recover_probe_runs(services)
    session = services.session
    runs = _probe_runs(session)
    verdicts = {verdict: 0 for verdict in Verdict}
    exposures = {level: 0 for level in ExposureLevel}
    for run in runs:
        row = session.scalar(select(TestResult).where(TestResult.run_id == run.id).order_by(TestResult.created_at.desc()))
        contract = ((row.result_data or {}).get("contract", {}) if row else {})
        try:
            verdicts[Verdict(contract.get("verdict"))] += 1
        except (ValueError, TypeError):
            pass
        try:
            exposures[ExposureLevel(contract.get("exposure_level"))] += 1
        except (ValueError, TypeError):
            pass
    return {"total_runs": len(runs), "verdict_distribution": verdicts,
            "exposure_distribution": exposures}


@router.get("/probe-audits/{run_id}", response_model=ProbeAuditStartResponse,
            responses={404: {"model": ErrorResponse}})
def get_probe_audit(run_id: uuid.UUID, services: ApiServices = Depends(get_api_services)):
    _recover_probe_runs(services)
    session = services.session
    run = session.get(TestRun, run_id)
    if run is None or (run.configuration or {}).get("suite_id") != "post-revocation-probe-audit":
        raise HTTPException(status_code=404, detail="Probe audit not found")
    row = session.scalar(select(TestResult).where(TestResult.run_id == run.id))
    return _probe_detail(run, row)


@router.get("/probe-audits/{run_id}/results", response_model=list[ProbeAuditResultResponse],
            responses={404: {"model": ErrorResponse}})
def get_probe_audit_results(run_id: uuid.UUID, services: ApiServices = Depends(get_api_services)):
    _recover_probe_runs(services)
    session = services.session
    run = session.get(TestRun, run_id)
    if run is None or (run.configuration or {}).get("suite_id") != "post-revocation-probe-audit":
        raise HTTPException(status_code=404, detail="Probe audit not found")
    rows = session.scalars(select(TestResult).where(TestResult.run_id == run_id)).all()
    return [{"result_id": row.id, "run_id": run_id, "target_id": row.target_id,
             "verdict": (row.result_data or {}).get("contract", {}).get("verdict"),
             "exposure_level": (row.result_data or {}).get("contract", {}).get("exposure_level"),
             "matched_expectation": (row.result_data or {}).get("contract", {}).get("matched_expectation"),
             "result": sanitize_value((row.result_data or {}).get("probe_result", {})),
             "created_at": row.created_at} for row in rows]


@router.get("/probe-audits/{run_id}/events", response_model=list[EvidenceResponse],
            responses={404: {"model": ErrorResponse}})
def get_probe_audit_events(run_id: uuid.UUID, services: ApiServices = Depends(get_api_services)):
    _recover_probe_runs(services)
    session = services.session
    run = session.get(TestRun, run_id)
    if run is None or (run.configuration or {}).get("suite_id") != "post-revocation-probe-audit":
        raise HTTPException(status_code=404, detail="Probe audit not found")
    rows = session.scalars(select(EvidenceEvent).where(EvidenceEvent.run_id == run_id)
                           .order_by(EvidenceEvent.event_seq)).all()
    return [{"event_id": row.id, "event_seq": row.event_seq, "run_id": row.run_id,
             "result_id": row.result_id, "event_type": row.event_type,
             "target_id": row.target_id, "cache_mode": row.cache_mode,
             "test_case": row.test_case, "event_data": sanitize_value(row.event_data or {}),
             "evidence": _event_evidence(sanitize_value(row.event_data or {})),
             "created_at": row.created_at} for row in rows]
