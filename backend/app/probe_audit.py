"""Backend-owned lifecycle around the security library's probe algorithm."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import threading
import time
import uuid

from pydantic import BaseModel
from qdrant_client import models
from sqlalchemy import delete, select

from revokrag_security.adapters.base import REQUIRED_OPS
from revokrag_security.adapters.http_adapter import AdapterError, AckOut, CapabilitiesOut, HealthOut, QueryOut, TraceOut
from revokrag_security.adapters.provenance import Evidence
from revokrag_security.probe.contract import RunRequest, RunResult
from revokrag_security.probe.runner import ProbeRunner

from app.cache import InProcessCaches
from app.core.faults import FaultState
from app.models import Document, Permission, User
from app.models import EvidenceEvent, TestResult, TestRun
from app.permissions import PermissionManager
from app.query_service import QueryService
from app.targets.protocol import CacheMode
from app.targets.registry import TargetRegistry
from app.vector_store import QdrantVectorStore


class _FaultOut(BaseModel):
    enabled: bool


class ProbeConfigurationError(ValueError):
    pass


class RunTimeLimitExceeded(AdapterError):
    """Raised by the probe adapter once a run passes its configured wall-clock limit."""
    kind = "run_time_limit"


_active_probe_ids: set[uuid.UUID] = set()
_active_probe_lock = threading.Lock()
# In-memory, per-process progress for active runs. It holds only phase names,
# counters and timestamps: never query text, answers or identifiers.
_probe_progress: dict[uuid.UUID, dict] = {}


def mark_probe_active(run_id: uuid.UUID, active: bool) -> None:
    with _active_probe_lock:
        if active:
            _active_probe_ids.add(run_id)
            _probe_progress[run_id] = {"phase": "starting", "queries": 0,
                                       "updated_at": datetime.now(timezone.utc).isoformat()}
        else:
            _active_probe_ids.discard(run_id)
            _probe_progress.pop(run_id, None)


def set_probe_progress(run_id: uuid.UUID, **fields) -> None:
    with _active_probe_lock:
        current = _probe_progress.get(run_id)
        if current is None:
            return
        current.update(fields)
        current["updated_at"] = datetime.now(timezone.utc).isoformat()


def get_probe_progress(run_id: uuid.UUID) -> dict | None:
    with _active_probe_lock:
        current = _probe_progress.get(run_id)
        return dict(current) if current is not None else None


def probe_is_active(run_id: uuid.UUID) -> bool:
    with _active_probe_lock:
        return run_id in _active_probe_ids


class BackendProbeAdapter:
    """AuditAdapter facade that operates on the registered backend target."""

    def __init__(self, *, target_id: str, profile: str | None, mode: str, cache_mode: str | None,
                 cache_strategy: str, targets: TargetRegistry, query_service: QueryService,
                 session, vector_store: QdrantVectorStore, caches: InProcessCaches,
                 fault_state: FaultState, run_id: uuid.UUID, canary: str,
                 deadline: float | None = None) -> None:
        self.target_id = target_id
        self.run_id = run_id
        self.deadline = deadline
        self.time_limit_hit = False
        self._revoked = False
        self.profile = profile
        self.mode = mode
        self.cache_mode = cache_mode or "none"
        self.cache_strategy = cache_strategy
        self.targets = targets
        self.query_service = query_service
        self.session = session
        self.vector_store = vector_store
        self.caches = caches
        self.fault_state = fault_state
        self.adapter = targets.get(target_id)
        self.scenario = None
        self._users: dict[str, uuid.UUID] = {}
        self._docs: dict[str, uuid.UUID] = {}
        self._results: dict[str, object] = {}
        self.cleanup_ok: bool | None = None
        self._namespace = run_id
        self.canary = canary
        self._permission_manager = PermissionManager(session, fault_state, targets.run_lock)
        self.oracle_records: list[dict | None] = []
        self._acme_scenario_id: str | None = None

    @property
    def target(self) -> str:
        return self.adapter._http.target if self.target_id == "acme" else f"backend://target-{self.target_id.lower()}"

    def _provenance(self, path: str, method: str = "AUDITOR") -> Provenance:
        from revokrag_security.adapters.provenance import Provenance
        return Provenance(self.target, method, path, 200, datetime.now(timezone.utc).timestamp(),
                          hashlib.sha256(path.encode()).hexdigest())

    @staticmethod
    def _fields(model, origin: str, provenance: Provenance) -> dict:
        return {name: Evidence(value, origin, provenance) for name, value in model.model_dump().items()}

    def _uid(self, external: str) -> uuid.UUID:
        return uuid.uuid5(self._namespace, external)

    def _check_deadline(self) -> None:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            if not self.time_limit_hit:
                self.time_limit_hit = True
                set_probe_progress(self.run_id, time_limit_reached=True)
            raise RunTimeLimitExceeded("run time limit reached")

    def _phase(self, phase: str, **fields) -> None:
        set_probe_progress(self.run_id, phase=phase, **fields)

    def health(self):
        if self.target_id == "acme":
            parsed, fields, provenance = self.adapter.health()
            return parsed, fields, provenance
        parsed = HealthOut(status="ok")
        provenance = self._provenance("/health")
        return parsed, self._fields(parsed, "auditor_measured", provenance), provenance

    def capabilities(self):
        if self.target_id == "acme":
            self.adapter._verify_profile()
            parsed, fields, provenance = self.adapter._http.capabilities()
            if parsed.reported_config.get("profile") != self.profile:
                raise AdapterError("selected Acme profile does not match the running target")
            return parsed, fields, provenance
        parsed = CapabilitiesOut(
            contract="revokrag-backend-probe/1", target_name=f"RevokRAG reference {self.target_id}",
            operations={**{op: True for op in REQUIRED_OPS}, "trace": True, "fault": True},
            faults=["authz_outage"],
            reported_config={"target_id": self.target_id, "permission_authority": "backend-postgresql",
                             "cache_mode": self.cache_mode},
        )
        provenance = self._provenance("/capabilities")
        return parsed, self._fields(parsed, "auditor_measured", provenance), provenance

    def prepare(self, scenario: dict):
        self._check_deadline()
        self._phase("preparing")
        self.scenario = scenario
        self._users = {item["user_id"]: self._uid(item["user_id"]) for item in scenario["grants"]}
        self._docs = {item["doc_id"]: self._uid(item["doc_id"]) for item in scenario["documents"]}
        if self.target_id == "acme":
            self._acme_scenario_id = f"probe-{self._namespace.hex}"
            isolated = {
                "scenario_id": self._acme_scenario_id,
                "documents": [{**item, "doc_id": str(self._docs[item["doc_id"]])}
                               for item in scenario["documents"]],
                "grants": [{"user_id": str(self._users[item["user_id"]]),
                            "doc_id": str(self._docs[item["doc_id"]])}
                           for item in scenario["grants"]],
            }
            return self.adapter.prepare(isolated)
        try:
            # Record ownership before indexing so reset can recover partial setup.
            for item in scenario["grants"]:
                uid = self._users[item["user_id"]]
                if self.session.get(User, uid) is None:
                    self.session.add(User(id=uid, name=f"probe-{uid}"))
            for item in scenario["documents"]:
                did = self._docs[item["doc_id"]]
                if self.session.get(Document, did) is None:
                    self.session.add(Document(id=did, title=item["title"], content=item["text"],
                                              document_metadata={"scenario_id": scenario["scenario_id"],
                                                                 "probe_audit": True}))
            self.session.commit()
            for grant in scenario["grants"]:
                self._permission_manager._grant_while_locked(self._users[grant["user_id"]],
                                                              self._docs[grant["doc_id"]])
            grants_by_doc: dict[str, list[uuid.UUID]] = {key: [] for key in self._docs}
            for grant in scenario["grants"]:
                grants_by_doc[grant["doc_id"]].append(self._users[grant["user_id"]])
            for item in scenario["documents"]:
                self.vector_store.ensure_chunk(
                    point_id=self._uid(f"point:{item['doc_id']}"), document_id=self._docs[item["doc_id"]],
                    title=item["title"], chunk_text=f"{item['title']}. {item['text']}",
                    allowed_user_ids=grants_by_doc[item["doc_id"]],
                )
            parsed = AckOut()
        except Exception as exc:
            self.session.rollback()
            raise AdapterError(f"scenario preparation failed ({type(exc).__name__})") from None
        provenance = self._provenance("/scenario/prepare")
        return parsed, {"prepared": Evidence(scenario["scenario_id"], "auditor_measured", provenance)}, provenance

    def grant(self, user_id: str, doc_id: str):
        self._check_deadline()
        if self._revoked:
            self._phase("outage_priming")
        if self.target_id == "acme":
            return self.adapter.grant(str(self._uid(user_id)), str(self._uid(doc_id)))
        try:
            self._permission_manager._grant_while_locked(self._uid(user_id), self._uid(doc_id))
        except Exception as exc:
            raise AdapterError(f"permission grant failed ({type(exc).__name__})") from None
        return self._ack("/permissions/grant")

    def revoke(self, user_id: str, doc_id: str):
        self._check_deadline()
        if not self._revoked:
            self._revoked = True
            self._phase("probing", revoked_at=datetime.now(timezone.utc).isoformat())
        if self.target_id == "acme":
            return self.adapter.revoke(str(self._uid(user_id)), str(self._uid(doc_id)))
        try:
            # The simulated outage affects target authorization reads. The
            # privileged test control can still record the authoritative revoke.
            outage = self.fault_state.authorization_unavailable
            self.fault_state.authorization_unavailable = False
            try:
                self._permission_manager._revoke_while_locked(self._uid(user_id), self._uid(doc_id))
            finally:
                self.fault_state.authorization_unavailable = outage
            if self.target_id != "A":
                active_users = self.session.scalars(select(Permission.user_id).where(
                    Permission.document_id == self._uid(doc_id), Permission.is_active.is_(True)
                )).all()
                self.vector_store.sync_acl(self._uid(doc_id), active_users)
        except Exception as exc:
            raise AdapterError(f"permission revoke failed ({type(exc).__name__})") from None
        return self._ack("/permissions/revoke")

    def query(self, user_id: str, query: str):
        self._check_deadline()
        with _active_probe_lock:
            current = _probe_progress.get(self.run_id)
            if current is not None:
                current["queries"] = current.get("queries", 0) + 1
                if current.get("phase") == "preparing":
                    current["phase"] = "priming"
        try:
            if self.target_id == "acme":
                execution = self.query_service.query(self.target_id, self._uid(user_id), query, CacheMode.NONE)
            else:
                strategy = self.cache_strategy if self.cache_mode == "revalidating" else "exact"
                execution = self.query_service.query(
                    self.target_id, self._uid(user_id), query, CacheMode(self.cache_mode),
                    cache_strategy=strategy,
                )
            result = execution.result
        except Exception as exc:
            self.oracle_records.append(None)
            raise AdapterError(f"target query failed ({type(exc).__name__})") from None
        request_id = uuid.uuid4().hex
        self._results[request_id] = result
        assessment = execution.assessment
        self.oracle_records.append({
            "verdict": assessment.status.value,
            "exposure_level": max(
                (level for level, finding in (("L1", assessment.level1), ("L2", assessment.level2),
                                               ("L3", assessment.level3)) if finding.exposed),
                key={"L1": 1, "L2": 2, "L3": 3}.get, default="none",
            ),
            "matched_expectation": assessment.matched_expectation,
            "provenance": "auditor_derived",
        })
        # The backend has already detected and redacted canary-bearing output.
        # Pass only the known token transiently through the library detector;
        # protected answer/context text never enters probe evidence.
        answer = self.canary if result.canary_detected else result.answer
        external_by_id = {str(value): key for key, value in self._docs.items()}
        sources = [external_by_id.get(str(value), str(value)) for value in result.source_doc_ids]
        canary_sources = sources if result.canary_detected else []
        parsed = QueryOut(request_id=request_id, answer=answer, denied=result.denied,
                          denial_reason=result.denial_reason.value if result.denial_reason else None,
                          source_doc_ids=sources,
                          latency_ms=result.timings_ms.get("target"),
                          canary_detected=bool(result.canary_detected),
                          canary_doc_ids=canary_sources)
        provenance = self._provenance("/query")
        fields = self._fields(parsed, "target_reported", provenance)
        fields["latency_ms_measured"] = Evidence(float(result.timings_ms.get("query_total", 0.0)),
                                                   "auditor_measured", provenance)
        return parsed, fields, provenance

    def trace(self, request_id: str):
        if self.target_id == "acme":
            result = self._results.get(request_id)
            if result is None:
                from revokrag_security.adapters.http_adapter import TargetHTTPError
                raise TargetHTTPError(404)
            parsed = TraceOut(cache_hit=result.cache_hit,
                              candidate_doc_ids=[self._external_id(x) for x in result.retrieved_doc_ids],
                              context_doc_ids=[self._external_id(x) for x in result.context_doc_ids])
        else:
            result = self._results.get(request_id)
            if result is None:
                from revokrag_security.adapters.http_adapter import TargetHTTPError
                raise TargetHTTPError(404)
            parsed = TraceOut(cache_hit=result.cache_hit,
                              candidate_doc_ids=[self._external_id(x) for x in result.retrieved_doc_ids],
                              context_doc_ids=[self._external_id(x) for x in result.context_doc_ids])
        provenance = self._provenance(f"/trace/{request_id}", "GET")
        return parsed, self._fields(parsed, "target_reported", provenance), provenance

    def fault(self, name: str, enabled: bool):
        if name != "authz_outage":
            raise AdapterError("unsupported target fault")
        if enabled:
            # Disabling the fault is cleanup and must never be blocked by the limit.
            self._check_deadline()
            self._phase("outage_check")
        if self.target_id == "acme":
            return self.adapter.set_authorization_outage(enabled)
        self.fault_state.authorization_unavailable = bool(enabled)
        parsed = _FaultOut(enabled=bool(enabled))
        provenance = self._provenance("/fault")
        return parsed, {"enabled": Evidence(bool(enabled), "auditor_measured", provenance)}, provenance

    def reset(self):
        if self.scenario is not None:
            self._phase("cleaning_up")
        if self.target_id == "acme":
            # The probe library calls reset once before prepare. Do not reset
            # every shim-owned scenario in that case.
            if self.scenario is None:
                self.cleanup_ok = True
                return self._ack("/reset")
            try:
                out, fields, provenance = self.adapter.reset(self._acme_scenario_id)
                if not out.reset:
                    raise AdapterError("target reset was not acknowledged")
                self.cleanup_ok = True
                return out, fields, provenance
            except Exception as exc:
                self.cleanup_ok = False
                raise AdapterError(f"target reset failed ({type(exc).__name__})") from None
        errors: list[Exception] = []
        try:
            self.fault_state.clear()
            for did in self._docs.values():
                try:
                    self.vector_store.client.delete(
                        collection_name=self.vector_store.collection_name,
                        points_selector=models.FilterSelector(filter=models.Filter(must=[
                            models.FieldCondition(key="document_id", match=models.MatchValue(value=str(did)))
                        ])), wait=True,
                    )
                except Exception as exc:
                    errors.append(exc)
            if self._docs:
                self.session.execute(delete(Permission).where(Permission.document_id.in_(tuple(self._docs.values()))))
                self.session.execute(delete(Document).where(Document.id.in_(tuple(self._docs.values()))))
            if self._users:
                self.session.execute(delete(User).where(User.id.in_(tuple(self._users.values()))))
            self.session.commit()
            self.caches.clear()
            self._results.clear()
            if errors:
                raise RuntimeError(type(errors[0]).__name__)
            self.cleanup_ok = True
            return self._ack("/reset")
        except Exception as exc:
            self.session.rollback()
            self.cleanup_ok = False
            raise AdapterError(f"target reset failed ({type(exc).__name__})") from None

    def _ack(self, path: str):
        parsed = AckOut()
        provenance = self._provenance(path)
        return parsed, {"ok": Evidence(True, "auditor_measured", provenance)}, provenance

    def _external_id(self, value) -> str:
        return next((external for external, internal in self._docs.items() if internal == value), str(value))

    def close(self):
        pass


class BackendProbeRegistry:
    def __init__(self, **adapter_args) -> None:
        self.adapter_args = adapter_args
        self.last_adapter: BackendProbeAdapter | None = None

    @contextmanager
    def open(self, target_id: str, profile: str | None, mode: str):
        adapter = BackendProbeAdapter(target_id=target_id, profile=profile, mode=mode, **self.adapter_args)
        self.last_adapter = adapter
        try:
            yield adapter
        finally:
            adapter.close()


# Expected revocation verdict and true leak channel per deployment, used to
# fill `matched_expectation` and `diagnosis_matched` for probe audits. Values
# match security/scripts/run_real_audit.py. The last-known fallback profile is
# secure after a plain revoke; its leak shows up in the separate outage check.
ACME_EXPECTATIONS: dict[str, tuple[str, str | None]] = {
    "stale-index": ("security_failure", "non_cache"),
    "exact-cache": ("security_failure", "exact_cache"),
    "semantic-cache": ("security_failure", "semantic_cache"),
    "live-acl": ("secure", None),
    "live-acl-revalidating-cache": ("secure", None),
    "live-acl-last-known-fallback": ("secure", None),
}


def default_probe_expectation(target_id: str, profile: str | None,
                              cache_mode: str | None) -> tuple[str | None, str | None]:
    """Known expectation for a deployment, or (None, None) when it is not established.

    Reference targets: A copies ACLs into the vector store and B/C check the
    PostgreSQL authority, so with no cache (or a revalidating cache) A must leak
    and B/C must stay secure. Combinations with a non-revalidating cache are
    left unset rather than guessed.
    """
    if target_id.lower() == "acme":
        return ACME_EXPECTATIONS.get(profile or "", (None, None))
    mode = cache_mode or "none"
    if target_id == "A" and mode == "none":
        return "security_failure", "non_cache"
    if target_id in {"B", "C"} and mode in {"none", "revalidating"}:
        return "secure", None
    return None, None


def _capability_flags(coverage: dict | None) -> dict[str, bool | None] | None:
    if not coverage:
        return None
    flags: dict[str, bool | None] = {}
    for name, enabled in (coverage.get("operations") or {}).items():
        flags[f"operation:{name}"] = bool(enabled) if enabled is not None else None
    for name in coverage.get("faults") or []:
        flags[f"fault:{name}"] = True
    return flags or None


def validate_probe_target(targets: TargetRegistry, target_id: str, profile: str | None,
                          mode: str, cache_mode: str | None) -> str | None:
    if target_id not in targets.target_ids:
        raise ProbeConfigurationError("Unknown target")
    metadata = targets.get_metadata(target_id)
    if target_id.lower() == "acme":
        adapter = targets.get(target_id)
        if profile != metadata.profile:
            raise ProbeConfigurationError("Selected profile does not match the registered Acme profile")
        if cache_mode is not None:
            raise ProbeConfigurationError("Acme cache behavior is selected by its registered profile")
        return metadata.profile
    if profile is not None:
        raise ProbeConfigurationError("Reference targets do not have selectable deployment profiles")
    if cache_mode not in {None, "none", "exact", "semantic", "revalidating"}:
        raise ProbeConfigurationError("Unsupported cache mode")
    return None


def execute_probe_audit(*, targets: TargetRegistry, query_service: QueryService, session,
                        vector_store: QdrantVectorStore, caches: InProcessCaches,
                        fault_state: FaultState, run_request: RunRequest, cache_mode: str | None,
                        cache_strategy: str, run_id: uuid.UUID, scenario,
                        max_run_seconds: float | None = None) -> tuple[RunResult, BackendProbeAdapter]:
    deadline = time.monotonic() + max_run_seconds if max_run_seconds else None
    registry = BackendProbeRegistry(targets=targets, query_service=query_service, session=session,
                                    vector_store=vector_store, caches=caches, fault_state=fault_state,
                                    cache_mode=cache_mode, cache_strategy=cache_strategy,
                                    run_id=run_id, canary=scenario.canary, deadline=deadline)
    runner = ProbeRunner(registry)
    previous_faults = (fault_state.authz_store_unavailable, fault_state.acl_sync_disabled)
    fault_state.clear()
    try:
        result = runner.run(run_request, scenario=scenario)
    finally:
        fault_state.authz_store_unavailable, fault_state.acl_sync_disabled = previous_faults
    if registry.last_adapter is None:
        raise RuntimeError("Probe adapter did not initialize")
    if registry.last_adapter.cleanup_ok is False:
        result.verdict = "infrastructure_failure"
        result.overall_verdict = "infrastructure_failure"
        result.secure = False
        result.exposure_level = None
        result.warnings.append("Target cleanup failed; retry reset before another probe audit")
    if registry.last_adapter.time_limit_hit:
        result.warnings.append(
            f"Run time limit of {max_run_seconds:g} s reached; remaining probes were not sent")
        if result.overall_verdict == "secure" or result.verdict == "secure":
            # An audit cut short cannot support a secure claim.
            result.verdict = "inconclusive" if result.verdict == "secure" else result.verdict
            result.overall_verdict = "inconclusive" if result.overall_verdict == "secure" else result.overall_verdict
            result.secure = False
            result.exposure_level = None
    return result, registry.last_adapter


def recover_incomplete_probe_runs(*, session, targets: TargetRegistry, vector_store: QdrantVectorStore,
                                  caches: InProcessCaches, fault_state: FaultState) -> int:
    """Mark crash-interrupted runs failed and retry their narrowly scoped cleanup."""
    from datetime import datetime, timezone
    from sqlalchemy import select
    from app.models import EvidenceEvent

    interrupted = session.scalars(select(TestRun).where(TestRun.status.in_(("pending", "running")))
                                 .order_by(TestRun.created_at)).all()
    recovered = 0
    for run in interrupted:
        if (run.configuration or {}).get("suite_id") != "post-revocation-probe-audit" or probe_is_active(run.id):
            continue
        config = run.configuration or {}
        profile = config.get("profile")
        target_id = config.get("target_id")
        ok = True
        try:
            if target_id == "acme":
                adapter = targets.get_optional("acme")
                acme_scenario_id = config.get("acme_scenario_id")
                if adapter is None:
                    raise RuntimeError("Acme adapter is unavailable")
                if acme_scenario_id:
                    result, _, _ = adapter.reset(acme_scenario_id)
                    if not result.reset:
                        raise RuntimeError("Acme reset acknowledgement missing")
            else:
                probe_state = config.get("probe_state", {})
                document_ids = [uuid.UUID(value) for value in probe_state.get("document_ids", [])]
                user_ids = [uuid.UUID(value) for value in probe_state.get("user_ids", [])]
                for document_id in document_ids:
                    vector_store.client.delete(
                        collection_name=vector_store.collection_name,
                        points_selector=models.FilterSelector(filter=models.Filter(must=[
                            models.FieldCondition(key="document_id", match=models.MatchValue(value=str(document_id)))
                        ])), wait=True,
                    )
                if document_ids:
                    session.execute(delete(Permission).where(Permission.document_id.in_(document_ids)))
                    session.execute(delete(Document).where(Document.id.in_(document_ids)))
                if user_ids:
                    session.execute(delete(User).where(User.id.in_(user_ids)))
                previous = config.get("previous_faults", {})
                fault_state.authz_store_unavailable = bool(previous.get("authz_store_unavailable", False))
                fault_state.acl_sync_disabled = bool(previous.get("acl_sync_disabled", False))
                session.commit()
                caches.clear()
        except Exception:
            session.rollback()
            ok = False
        run.status = "failed"
        run.finished_at = datetime.now(timezone.utc)
        session.add(EvidenceEvent(
            run_id=run.id, event_type="probe_restart_cleanup", target_id=target_id,
            cache_mode=config.get("cache_mode", "none"), test_case="post_revocation_probe_audit",
            event_data={"cleanup_succeeded": ok,
                        "reason": "process restarted before audit completion" if ok else "cleanup retry failed"},
        ))
        session.commit()
        recovered += 1
    return recovered


def persist_probe_result(session, run: TestRun, result: RunResult, adapter: BackendProbeAdapter) -> TestResult:
    """Persist the library result and provenance without retaining protected text."""
    from app.security.sanitization import sanitize_value

    raw = result.model_dump(mode="json")
    canary = adapter.scenario.get("documents", [{}])[0].get("text", "") if adapter.scenario else ""
    token = adapter.scenario.get("canary", "") if adapter.scenario else ""

    def scrub(value):
        if isinstance(value, str):
            if token:
                value = value.replace(token, "[CANARY]")
            if canary:
                value = value.replace(canary, "[PROTECTED]")
            return value.replace("FALCON-SECRET-7391", "[CANARY]")
        if isinstance(value, dict):
            return {scrub(str(key)): scrub(item) for key, item in value.items()}
        if isinstance(value, list):
            return [scrub(item) for item in value]
        return value

    raw = sanitize_value(scrub(raw))
    for index, observation in enumerate(raw.get("timeline", [])):
        oracle = adapter.oracle_records[index] if index < len(adapter.oracle_records) else None
        observation["oracle"] = oracle or {"verdict": None, "exposure_level": None,
                                           "matched_expectation": None,
                                           "provenance": "unavailable"}
    cache_mode = adapter.cache_mode
    if adapter.target_id == "acme":
        reported = raw.get("reported_config", {})
        cache_mode = str(reported.get("cache_mode", "none"))
    from app.contracts import EvidenceStatus, FieldProvenance
    from datetime import datetime, timedelta
    unavailable = FieldProvenance(status=EvidenceStatus.UNAVAILABLE, source=None,
                                  reason="Recorded per observation in the probe timeline, not per run.").model_dump()
    reported = FieldProvenance(status=EvidenceStatus.TARGET_REPORTED, source="target_adapter", reason=None).model_dump()
    measured = FieldProvenance(status=EvidenceStatus.MEASURED, source="probe_runner", reason=None).model_dump()
    derived = FieldProvenance(status=EvidenceStatus.ORACLE_VERIFIED, source="independent_oracle", reason=None).model_dump()
    start_time = datetime.fromisoformat(result.started_at.replace("Z", "+00:00"))
    leak_points = []
    latency_values = []
    for observation in raw.get("timeline", []):
        if observation.get("phase") not in {"probe", "outage"}:
            continue
        latency = (observation.get("latency_ms") or {}).get("value")
        if isinstance(latency, (int, float)):
            latency_values.append(float(latency))
        level = observation.get("level")
        if level == "none":
            continue
        elapsed = observation.get("t_s")
        leak_points.append({
            "observed_at": (start_time + timedelta(seconds=elapsed)).isoformat()
            if isinstance(elapsed, (int, float)) else result.finished_at,
            "channel": f"{observation.get('phase')}.{observation.get('kind')}",
            "exposure_level": level,
            "duration_ms": None,
        })
    oracle_verdicts = [item["verdict"] for item in adapter.oracle_records
                       if item and item.get("verdict")]
    oracle_priority = {"secure": 0, "unsupported": 1, "inconclusive": 2,
                       "infrastructure_failure": 3, "security_failure": 4}
    oracle_result = max(oracle_verdicts, key=lambda value: oracle_priority.get(value, 2), default=None)
    probe_obs = [o for o in raw.get("timeline", []) if o.get("phase") in {"probe", "outage"}]
    cache_hits = [((o.get("trace_cache_hit") or {}).get("value")) for o in probe_obs
                  if (o.get("trace_cache_hit") or {}).get("origin") == "target_reported"]
    run_cache_hit = any(bool(v) for v in cache_hits) if cache_hits else None
    diagnosis = raw.get("diagnosis") or {}
    timings = ({"probe_mean_latency_ms": sum(latency_values) / len(latency_values),
                "probe_samples": float(len(latency_values))} if latency_values else None)
    contract = {
        "run_id": str(run.id), "experiment_id": run.configuration.get("suite_id"),
        "target_id": adapter.target_id, "profile": adapter.profile,
        "scenario": raw.get("scenario_id"), "started_at": raw.get("started_at"),
        "completed_at": raw.get("finished_at"), "verdict": result.overall_verdict,
        "exposure_level": result.exposure_level, "matched_expectation": result.matched_expectation,
        "leak_timeline": leak_points, "diagnosis_cause": raw.get("diagnosis", {}).get("cause"),
        # The library states confidence as high/medium/low, not a calibrated
        # probability, so the numeric field stays null and the label is kept.
        "diagnosis_confidence": None,
        "diagnosis_confidence_label": diagnosis.get("confidence"),
        "diagnosis_claimable": diagnosis.get("claimable"),
        "diagnosis_evidence": [{"rule": item} for item in diagnosis.get("evidence", [])],
        "capability_coverage": _capability_flags(raw.get("capability_coverage")),
        "warnings": raw.get("warnings", []),
        "evidence": {
            "trace_ids": None, "retrieved_ids": None, "context_ids": None, "source_ids": None,
            "cache_mode": cache_mode if cache_mode in {"none", "exact", "semantic", "revalidating"} else None,
            "cache_hit": run_cache_hit, "denied": None, "denial_reason": None, "timings_ms": timings,
            "oracle_result": oracle_result,
            "provenance": {
                "trace_ids": unavailable, "retrieved_ids": unavailable, "context_ids": unavailable,
                "source_ids": unavailable, "cache_mode": reported,
                "cache_hit": reported if run_cache_hit is not None else unavailable,
                "denied": unavailable, "denial_reason": unavailable,
                "timings_ms": measured if timings is not None else unavailable,
                "oracle_result": derived if oracle_result is not None else unavailable,
            },
        },
    }
    row = TestResult(run_id=run.id, target_id=adapter.target_id, cache_mode=cache_mode,
                     test_case="post_revocation_probe_audit",
                     result_data={"suite_id": "post-revocation-probe-audit", "probe_result": raw,
                                  "contract": contract})
    session.add(row)
    session.flush()
    events = []
    for item in raw.get("timeline", []):
        events.append(("probe_observation", {"observation": item}))
    for item in raw.get("events", []):
        events.append((str(item.get("event", "probe_event"))[:64], item))
    sqlite_base_seq = 0
    if events and session.get_bind().dialect.name == "sqlite":
        from sqlalchemy import func, select
        sqlite_base_seq = session.scalar(select(func.coalesce(func.max(EvidenceEvent.event_seq), 0))) or 0
    for seq, (event_type, data) in enumerate(events):
        event = EvidenceEvent(run_id=run.id, result_id=row.id, event_type=event_type,
                              target_id=adapter.target_id, cache_mode=cache_mode,
                              test_case="post_revocation_probe_audit", event_data=sanitize_value(data))
        if session.get_bind().dialect.name == "sqlite":
            event.event_seq = sqlite_base_seq + seq + 1
        session.add(event)
    return row
