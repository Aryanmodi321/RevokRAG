"""Request-scoped service wiring over the existing shared backend state."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends
from sqlalchemy.orm import Session, sessionmaker

from app.cache import InProcessCaches, get_in_process_caches
from app.core.faults import FaultState, get_fault_state
from app.core.run_lock import RunLock, get_run_lock
from app.db.session import get_db, get_oracle_engine
from app.experiment_runner import ExperimentRunner
from app.query_service import QueryService
from app.scenarios import ScenarioManager
from app.security.oracle import SecurityOracle
from app.targets.registry import TargetRegistry
from app.vector_store import QdrantVectorStore, get_local_vector_store


@dataclass(frozen=True)
class ApiServices:
    session: Session
    vector_store: QdrantVectorStore
    fault_state: FaultState
    caches: InProcessCaches
    run_lock: RunLock
    scenario: ScenarioManager
    targets: TargetRegistry
    oracle: SecurityOracle
    query_service: QueryService
    runner: ExperimentRunner


def get_vector_store() -> QdrantVectorStore:
    return get_local_vector_store()


def get_api_services(
    session: Session = Depends(get_db),
    vector_store: QdrantVectorStore = Depends(get_vector_store),
    fault_state: FaultState = Depends(get_fault_state),
    caches: InProcessCaches = Depends(get_in_process_caches),
    run_lock: RunLock = Depends(get_run_lock),
) -> ApiServices:
    """Reuse shared process state and build services bound to this request session."""
    targets = TargetRegistry(session, vector_store, fault_state, run_lock)
    oracle = SecurityOracle(
        sessionmaker(bind=get_oracle_engine(), expire_on_commit=False),
        acme_adapter=targets.get_optional("acme"),
    )
    scenario = ScenarioManager(session, vector_store, fault_state, caches, run_lock)
    query_service = QueryService(
        session=session,
        targets=targets,
        oracle=oracle,
        vector_store=vector_store,
        fault_state=fault_state,
        caches=caches,
        run_lock=run_lock,
    )
    runner = ExperimentRunner(
        session=session,
        scenario=scenario,
        query_service=query_service,
        oracle=oracle,
        fault_state=fault_state,
        run_lock=run_lock,
    )
    return ApiServices(
        session, vector_store, fault_state, caches, run_lock, scenario, targets, oracle, query_service, runner
    )
