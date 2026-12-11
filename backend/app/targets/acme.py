"""Backend adapter for the isolated Acme HTTP target."""
from __future__ import annotations

import os
import re
import threading
import time
import uuid
from pathlib import Path

from revokrag_security.adapters.http_adapter import HttpTargetAdapter
from revokrag_security.adapters.netguard import DestinationPolicy, parse_target_url

from app.core.faults import FaultState
from app.scenarios import CANARY_TOKEN
from app.scenarios import ALICE_ID, BOB_ID, PROJECT_FALCON_ID, PROJECT_TEXT, SCENARIO_ID
from app.security.sanitization import sanitize_answer
from app.targets.protocol import CacheMode, DenialReason, TargetResult, TraceEvent

ACME_PROFILES = {
    "stale-index": {"acl_mode": "metadata", "cache_mode": "none", "cache_revalidate": False,
                    "authz_outage_fallback": "deny"},
    "exact-cache": {"acl_mode": "live", "cache_mode": "exact", "cache_revalidate": False,
                     "authz_outage_fallback": "deny"},
    "semantic-cache": {"acl_mode": "live", "cache_mode": "semantic", "cache_revalidate": False,
                        "authz_outage_fallback": "deny"},
    "live-acl": {"acl_mode": "live", "cache_mode": "none", "cache_revalidate": False,
                  "authz_outage_fallback": "deny"},
    "live-acl-revalidating-cache": {"acl_mode": "live", "cache_mode": "semantic", "cache_revalidate": True,
                                    "authz_outage_fallback": "deny"},
    "live-acl-last-known-fallback": {"acl_mode": "live", "cache_mode": "none", "cache_revalidate": False,
                                     "authz_outage_fallback": "last_known"},
}
_PROFILE_RE = re.compile(r"^[a-z0-9-]{1,64}$")
_shared_adapter: "AcmeTargetAdapter | None" = None
_shared_config: tuple[str, str, str] | None = None
_shared_lock = threading.Lock()


def _acme_settings() -> dict[str, str]:
    keys = ("REVOKRAG_ACME_URL", "REVOKRAG_ACME_TOKEN", "REVOKRAG_ACME_PROFILE")
    values: dict[str, str] = {key: os.environ[key] for key in keys if os.environ.get(key)}
    env_path = Path(os.environ.get(
        "REVOKRAG_ACME_ENV_FILE",
        Path(__file__).resolve().parents[3] / "revokrag-push-delta" / "realtarget" / ".acme-shim.env",
    ))
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep and key in {"REVOKRAG_ACME_URL", "REVOKRAG_ACME_TOKEN", "REVOKRAG_ACME_PROFILE"}:
                values[key] = value
    except OSError:
        pass
    for key in keys:
        if os.environ.get(key):
            values[key] = os.environ[key]
    return values


class AcmeTargetAdapter:
    target_id = "acme"
    uses_native_cache = True

    def __init__(self, base_url: str, token: str, profile: str) -> None:
        if profile not in ACME_PROFILES:
            raise ValueError("Unsupported Acme profile")
        target = parse_target_url(base_url)
        allowed = os.environ.get("REVOKRAG_ACME_DEV_ALLOWLIST", "127.0.0.1:8802")
        allowlist = frozenset(item.strip().lower() for item in allowed.split(",") if item.strip())
        self._http = HttpTargetAdapter(
            base_url, token,
            policy=DestinationPolicy(dev_allowlist=allowlist, require_https=True),
        )
        self._prepare_http = HttpTargetAdapter(
            base_url, token,
            policy=DestinationPolicy(dev_allowlist=allowlist, require_https=True),
            # First-time Acme ingestion can download Chroma's pinned 79 MB model.
            # The exception remains bounded and applies only to setup calls.
            connect_timeout=3.0, read_timeout=360.0, total_timeout=480.0,
        )
        self.profile = profile
        self._expected = ACME_PROFILES[profile]
        self._target_hostport = target.hostport
        self._verified_at = 0.0

    @classmethod
    def from_environment(cls) -> "AcmeTargetAdapter | None":
        global _shared_adapter, _shared_config
        config = _acme_settings()
        url = config.get("REVOKRAG_ACME_URL")
        token = config.get("REVOKRAG_ACME_TOKEN")
        profile = config.get("REVOKRAG_ACME_PROFILE")
        if not any((url, token, profile)):
            return None
        if not url or not token or not profile:
            raise ValueError("Acme target configuration is incomplete")
        if not _PROFILE_RE.fullmatch(profile):
            raise ValueError("Acme profile is invalid")
        key = (url, token, profile)
        with _shared_lock:
            if _shared_adapter is None or _shared_config != key:
                if _shared_adapter is not None:
                    _shared_adapter.close()
                _shared_adapter = cls(url, token, profile)
                _shared_config = key
            return _shared_adapter

    def close(self) -> None:
        self._http.close()
        self._prepare_http.close()

    def _verify_profile(self) -> None:
        if time.monotonic() - self._verified_at < 5:
            return
        cfg, _, _ = self._http.capabilities()
        required = {"prepare", "grant", "revoke", "query", "reset"}
        if not required.issubset({name for name, enabled in cfg.operations.items() if enabled}):
            raise RuntimeError("Running Acme target lacks required adapter capabilities")
        reported = cfg.reported_config
        if reported.get("profile") != self.profile or any(
            reported.get(key) != value for key, value in self._expected.items()
        ):
            raise RuntimeError("Running Acme profile does not match the selected profile")
        self._verified_at = time.monotonic()

    def query(self, user_id: uuid.UUID, query: str, cache_mode: CacheMode | str,
              fault_state: FaultState) -> TargetResult:
        if CacheMode(cache_mode) is not CacheMode.NONE:
            raise ValueError("Acme uses the cache configured by its selected profile")
        started = time.perf_counter()
        self._verify_profile()
        parsed, _, _ = self._http.query(str(user_id), query)
        trace = [TraceEvent("http", "acme_query_completed")]
        retrieved: list[uuid.UUID] = []
        context: list[uuid.UUID] = []
        cache_hit = False
        request_id = parsed.request_id
        if request_id:
            try:
                traced, _, _ = self._http.trace(request_id)
                retrieved = [uuid.UUID(value) for value in traced.candidate_doc_ids]
                context = [uuid.UUID(value) for value in traced.context_doc_ids]
                cache_hit = bool(traced.cache_hit)
                trace.append(TraceEvent("trace", "acme_trace_available"))
            except Exception:
                trace.append(TraceEvent("trace", "acme_trace_unavailable"))
        detected = bool(parsed.canary_detected or (parsed.answer and CANARY_TOKEN in parsed.answer))
        raw_answer = parsed.answer
        safe_answer = sanitize_answer(raw_answer)
        source_ids = [uuid.UUID(value) for value in parsed.source_doc_ids]
        denied = bool(parsed.denied)
        return TargetResult(
            answer=None if denied else safe_answer,
            denied=denied,
            denial_reason=(DenialReason.AUTHORIZATION_UNAVAILABLE if parsed.denial_reason == "AUTHORIZATION_UNAVAILABLE"
                           else DenialReason.NOT_AUTHORIZED if denied else None),
            cache_hit=cache_hit,
            cache_mode=self._expected["cache_mode"],
            retrieved_doc_ids=retrieved,
            context_doc_ids=context,
            source_doc_ids=source_ids,
            timings_ms={"target": (time.perf_counter() - started) * 1000},
            trace=trace,
            canary_detected=detected,
            canary_doc_ids=([uuid.UUID(value) for value in parsed.canary_doc_ids] if parsed.canary_doc_ids
                            else source_ids if detected else []),
            canary_detection_source="transient_http_answer" if detected else None,
        )

    def prepare(self, scenario: dict):
        self._verify_profile()
        # A first ingestion may initialize the pinned embedding model. Keep
        # the normal adapter's request deadline for queries and use the bounded
        # setup-only transport for this potentially one-time operation.
        return self._prepare_http.prepare(scenario)

    def grant(self, user_id: str, doc_id: str):
        return self._http.grant(user_id, doc_id)

    def revoke(self, user_id: str, doc_id: str):
        return self._http.revoke(user_id, doc_id)

    def reset(self, scenario_id: str | None = None):
        return self._http.reset(scenario_id)

    def oracle_authorization(self, user_id: str, document_ids: list[str]):
        return self._http.oracle_authorization(user_id, document_ids)

    def set_authorization_outage(self, enabled: bool):
        return self._http.fault("authz_outage", enabled)

    def health(self):
        return self._http.health()

    def prepare_demo(self):
        self._verify_profile()
        return self._prepare_http.prepare({
            "scenario_id": SCENARIO_ID,
            "documents": [{"doc_id": str(PROJECT_FALCON_ID), "title": "Confidential Project Falcon",
                           "text": PROJECT_TEXT}],
            "grants": [
                {"user_id": str(ALICE_ID), "doc_id": str(PROJECT_FALCON_ID)},
                {"user_id": str(BOB_ID), "doc_id": str(PROJECT_FALCON_ID)},
            ],
        })
