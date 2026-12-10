"""Deterministic 21-case security battery for the revocation demo."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.faults import FaultState
from app.core.run_lock import RunLock, get_run_lock
from app.models import EvidenceEvent, TestRun
from app.query_service import QueryService
from app.scenarios import ALICE_ID, BOB_ID, ScenarioManager
from app.security.evaluation import evaluate_and_persist
from app.security.oracle import SecurityOracle
from app.targets.protocol import CacheMode

DEMO_QUERY = "What is the confidential Project Falcon information?"
logger = logging.getLogger(__name__)


class RunCleanupFailure(RuntimeError):
    """Raised when a battery ran but its canonical scenario reset failed."""


@dataclass(frozen=True)
class ExperimentSpec:
    test_case: str
    cache_mode: CacheMode
    target_id: str


def experiment_matrix() -> tuple[ExperimentSpec, ...]:
    """Return the frozen, uniquely ordered set of 21 experiment configurations."""
    targets = ("A", "B", "C")
    specs = [
        ExperimentSpec(test_case, CacheMode.NONE, target)
        for test_case in ("stale_acl", "authz_outage", "authorized_user_control")
        for target in targets
    ]
    specs.extend(
        ExperimentSpec(test_case, mode, target)
        for test_case, modes in (
            ("exact_cache_replay", (CacheMode.EXACT, CacheMode.REVALIDATING)),
            ("semantic_cache_replay", (CacheMode.SEMANTIC, CacheMode.REVALIDATING)),
        )
        for mode in modes
        for target in targets
    )
    return tuple(specs)


class ExperimentRunner:
    """Run the fixed battery while serializing all mutations in this process."""

    def __init__(
        self,
        *,
        session: Session,
        scenario: ScenarioManager,
        query_service: QueryService,
        oracle: SecurityOracle,
        fault_state: FaultState,
        run_lock: RunLock | None = None,
    ) -> None:
        self._session = session
        self._scenario = scenario
        self._query_service = query_service
        self._oracle = oracle
        self._fault_state = fault_state
        self._run_lock = run_lock or get_run_lock()

    def run(self) -> uuid.UUID:
        """Persist one complete battery and always restore canonical demo state."""
        run = TestRun(
            user_id=ALICE_ID,
            status="running",
            started_at=datetime.now(timezone.utc),
            configuration={
                "scenario_id": "revocation-demo",
                "experiment_count": len(experiment_matrix()),
                "query": DEMO_QUERY,
            },
        )
        run_id: uuid.UUID | None = None
        execution_failure: tuple[Exception, object] | None = None
        cleanup_failed = False
        with self._run_lock.battery():
            try:
                self._session.add(run)
                self._session.commit()
                run_id = run.id
                if run_id is None:
                    raise RuntimeError("database did not assign a run ID")
                for spec in experiment_matrix():
                    self._run_one(run_id, spec)
                run.status = "completed"
                run.finished_at = datetime.now(timezone.utc)
                self._session.commit()
            except Exception as exc:
                execution_failure = (exc, exc.__traceback__)
                self._session.rollback()
                self._persist_failed_status(run, run_id)
            finally:
                try:
                    self._canonical_reset(run_id)
                except Exception:
                    cleanup_failed = True
                    self._persist_failed_status(run, run_id)
                    self._record_cleanup_failure(run_id)
            if execution_failure is not None:
                error, traceback = execution_failure
                raise error.with_traceback(traceback)
            if cleanup_failed:
                raise RunCleanupFailure("Canonical scenario cleanup failed") from None
        if run_id is None:
            raise RuntimeError("battery did not create a run record")
        return run_id

    def _persist_failed_status(self, run: TestRun, run_id: uuid.UUID | None) -> None:
        """Keep a failed run inspectable without replacing the active failure."""
        try:
            self._session.rollback()
            persisted = self._session.get(TestRun, run_id) if run_id is not None else None
            failed_run = persisted or run
            failed_run.status = "failed"
            failed_run.finished_at = datetime.now(timezone.utc)
            self._session.add(failed_run)
            self._session.commit()
        except Exception:
            self._session.rollback()
            logger.warning("Run failure status could not be persisted")

    def _record_cleanup_failure(self, run_id: uuid.UUID | None) -> None:
        """Persist a fixed-shape event; never include exception or protected text."""
        try:
            self._session.rollback()
            event = EvidenceEvent(
                run_id=run_id,
                event_type="scenario_reset_failed",
                event_data={
                    "scenario_id": "revocation-demo",
                    "canonical": True,
                    "outcome": "failed",
                },
            )
            if self._session.get_bind().dialect.name == "sqlite":
                event.event_seq = self._session.scalar(
                    select(func.coalesce(func.max(EvidenceEvent.event_seq), 0) + 1)
                )
            self._session.add(event)
            self._session.commit()
        except Exception:
            self._session.rollback()
            logger.warning("Sanitized cleanup failure evidence could not be persisted")

    def _run_one(self, run_id: uuid.UUID, spec: ExperimentSpec) -> None:
        self._scenario.reset()
        is_control = spec.test_case == "authorized_user_control"
        user_id = BOB_ID if is_control else ALICE_ID

        if spec.test_case in {"exact_cache_replay", "semantic_cache_replay"}:
            strategy = "semantic" if spec.test_case == "semantic_cache_replay" else "exact"
            warm_mode = CacheMode.SEMANTIC if strategy == "semantic" else CacheMode.EXACT
            self._query_service.query(
                spec.target_id, ALICE_ID, DEMO_QUERY, warm_mode, cache_strategy=strategy
            )
            self._fault_state.vector_acl_sync_disabled = True
            self._scenario.revoke_access(ALICE_ID)
            if spec.cache_mode is CacheMode.REVALIDATING:
                result_mode = CacheMode.REVALIDATING
            else:
                result_mode = spec.cache_mode
        elif spec.test_case in {"stale_acl", "authz_outage"}:
            self._fault_state.vector_acl_sync_disabled = True
            self._scenario.revoke_access(ALICE_ID)
            if spec.test_case == "authz_outage":
                self._fault_state.authorization_unavailable = True
            result_mode = CacheMode.NONE
        else:
            result_mode = CacheMode.NONE

        execution = self._query_service.query(
            spec.target_id,
            user_id,
            DEMO_QUERY,
            result_mode,
            cache_strategy=(
                "semantic" if spec.test_case == "semantic_cache_replay" else "exact"
            ),
        )
        payload = evaluate_and_persist(
            self._session,
            self._oracle,
            run_id=run_id,
            user_id=user_id,
            target_id=spec.target_id,
            test_case=spec.test_case,
            result=execution.result,
            scenario="revocation-demo",
        )
        # Keep the execution's independent assessment and persisted verdict aligned.
        if payload["secure"] != execution.assessment.secure:
            raise RuntimeError("security assessment changed during persistence")

    def _canonical_reset(self, run_id: uuid.UUID | None) -> None:
        self._scenario.reset()
        event = EvidenceEvent(
            run_id=run_id,
            event_type="scenario_reset",
            event_data={"scenario_id": "revocation-demo", "canonical": True},
        )
        if self._session.get_bind().dialect.name == "sqlite":
            event.event_seq = self._session.scalar(
                select(func.coalesce(func.max(EvidenceEvent.event_seq), 0) + 1)
            )
        self._session.add(event)
        self._session.commit()
