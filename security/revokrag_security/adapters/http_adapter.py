"""Generic HTTP target adapter (client side of the RevokRAG adapter contract v0).

Endpoints, all under the target's base URL and `/revokrag/v1`:
  GET  /health                 GET  /capabilities
  POST /scenario/prepare       POST /permissions/grant   POST /permissions/revoke
  POST /query                  GET  /trace/{request_id}  (optional)
  POST /fault                  (optional)                POST /reset

Controls: SSRF vetting and IP pinning on every call (netguard), connect/read/
total timeouts, a hard response-size cap enforced while streaming, redirects
refused (never followed), JSON only, bearer token sent only in the
Authorization header and never logged or put in a URL, proxy env ignored so the
pinned address is what is actually dialled. Every parsed value is wrapped as
`Evidence(origin="target_reported", provenance=...)`.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .base import REQUIRED_OPS
from .netguard import DestinationError, DestinationPolicy, parse_target_url
from .provenance import Evidence, Provenance

log = logging.getLogger("revokrag.adapter")
API = "/revokrag/v1"
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class AdapterError(RuntimeError):
    kind = "adapter_error"


class BlockedDestination(AdapterError):
    kind = "blocked_destination"


class RedirectRefused(AdapterError):
    kind = "redirect_refused"


class ResponseTooLarge(AdapterError):
    kind = "response_too_large"


class TargetTimeout(AdapterError):
    kind = "timeout"


class TargetHTTPError(AdapterError):
    kind = "http_error"

    def __init__(self, status: int):
        super().__init__(f"target returned HTTP {status}")
        self.status = status


class MalformedResponse(AdapterError):
    kind = "malformed_response"


# ---------------------------------------------------------- response schemas
class _Strict(BaseModel):
    model_config = ConfigDict(extra="ignore", str_max_length=20000)


class HealthOut(_Strict):
    status: str = Field(max_length=32)
    acl_sync: dict | None = None


class CapabilitiesOut(_Strict):
    contract: str = Field(max_length=64)
    target_name: str = Field(default="unknown", max_length=128)
    operations: dict[str, bool]
    faults: list[str] = Field(default_factory=list, max_length=32)
    reported_config: dict = Field(default_factory=dict, max_length=64)


class QueryOut(_Strict):
    request_id: str | None = Field(default=None, max_length=128)
    answer: str | None = None
    denied: bool | None = None
    denial_reason: str | None = Field(default=None, max_length=64)
    source_doc_ids: list[str] = Field(default_factory=list, max_length=256)
    latency_ms: float | None = None
    canary_detected: bool = False
    canary_doc_ids: list[str] = Field(default_factory=list, max_length=256)


class TraceOut(_Strict):
    cache_hit: bool | None = None
    candidate_doc_ids: list[str] = Field(default_factory=list, max_length=256)
    context_doc_ids: list[str] = Field(default_factory=list, max_length=256)


class AuthorizationSnapshotOut(_Strict):
    authorized_document_ids: list[str] = Field(default_factory=list, max_length=256)
    canary_document_ids: list[str] = Field(default_factory=list, max_length=256)


class AckOut(_Strict):
    pass


class ResetOut(_Strict):
    reset: bool


class FaultOut(_Strict):
    permissions_db_down: bool


class HttpTargetAdapter:
    REQUIRED_OPS = REQUIRED_OPS

    def __init__(self, base_url: str, token: str | None = None, *, policy: DestinationPolicy | None = None,
                 connect_timeout: float = 3.0, read_timeout: float = 15.0, total_timeout: float = 20.0,
                 max_response_bytes: int = 256 * 1024, transport: httpx.BaseTransport | None = None):
        self._target = parse_target_url(base_url)        # rejects userinfo/query in URL
        self._token = token
        self._policy = policy or DestinationPolicy()
        self._timeout = httpx.Timeout(connect=connect_timeout, read=read_timeout,
                                      write=read_timeout, pool=connect_timeout)
        self._total = total_timeout
        self._max = max_response_bytes
        self._client = httpx.Client(follow_redirects=False, trust_env=False, timeout=self._timeout,
                                    transport=transport)

    def __repr__(self) -> str:                         # never shows the token
        return f"HttpTargetAdapter({self._target.redacted()!r}, token={'<set>' if self._token else None})"

    @property
    def target(self) -> str:
        return self._target.redacted()

    def close(self) -> None:
        self._client.close()

    # ------------------------------------------------------------ transport
    def _call(self, method: str, path: str, body: dict | None = None) -> tuple[Any, Provenance]:
        if not path.startswith("/") or ".." in path or "//" in path:
            raise AdapterError("invalid adapter path")
        try:
            ip = self._policy.vet(self._target)
        except DestinationError as e:
            raise BlockedDestination(str(e)) from None
        t = self._target
        host_for_url = f"[{ip}]" if ":" in ip else ip
        url = f"{t.scheme}://{host_for_url}:{t.port}{t.base_path}{API}{path}"
        default_port = {"http": 80, "https": 443}[t.scheme]
        headers = {"Host": t.url_host if t.port == default_port else t.hostport, "Accept": "application/json",
                   "Accept-Encoding": "identity"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        ext = {"sni_hostname": t.host} if t.scheme == "https" else {}
        deadline = time.monotonic() + self._total
        req = self._client.build_request(method, url, json=body, headers=headers, extensions=ext)
        try:
            resp = self._client.send(req, stream=True)
        except httpx.TimeoutException:
            raise TargetTimeout(f"{method} {path} timed out") from None
        except httpx.HTTPError as e:
            raise AdapterError(f"{method} {path} failed: {type(e).__name__}") from None
        try:
            if 300 <= resp.status_code < 400:
                raise RedirectRefused(f"{method} {path} answered a redirect; redirects are never followed")
            chunks, size = [], 0
            for chunk in resp.iter_bytes():      # decoded, so the cap also bounds decompression
                size += len(chunk)
                if size > self._max:
                    raise ResponseTooLarge(f"{method} {path} response exceeded {self._max} bytes")
                if time.monotonic() > deadline:
                    raise TargetTimeout(f"{method} {path} exceeded the total deadline")
                chunks.append(chunk)
        except httpx.TimeoutException:
            raise TargetTimeout(f"{method} {path} timed out") from None
        finally:
            resp.close()
        raw = b"".join(chunks)
        log.info("adapter %s %s -> %s (%d bytes)", method, path, resp.status_code, len(raw))
        if resp.status_code >= 400:
            raise TargetHTTPError(resp.status_code)
        if "application/json" not in resp.headers.get("content-type", ""):
            raise MalformedResponse(f"{method} {path} did not return JSON")
        try:
            data = json.loads(raw)
        except ValueError:
            raise MalformedResponse(f"{method} {path} returned invalid JSON") from None
        prov = Provenance(self.target, method, path, resp.status_code, time.time(),
                          hashlib.sha256(raw).hexdigest())
        return data, prov

    def _typed(self, model: type[BaseModel], method: str, path: str, body: dict | None = None):
        data, prov = self._call(method, path, body)
        if not isinstance(data, dict):
            raise MalformedResponse(f"{method} {path} returned a non-object")
        try:
            parsed = model.model_validate(data)
        except ValidationError as e:
            raise MalformedResponse(f"{method} {path} failed schema validation ({e.error_count()} errors)") from None
        fields = {k: Evidence(v, "target_reported", prov) for k, v in parsed.model_dump().items()}
        return parsed, fields, prov

    @staticmethod
    def _seg(value: str) -> str:
        if not _SAFE_SEGMENT.match(value):
            raise AdapterError("unsafe identifier for a URL path segment")
        return value

    # -------------------------------------------------------- contract ops
    def health(self):
        return self._typed(HealthOut, "GET", "/health")

    def capabilities(self):
        return self._typed(CapabilitiesOut, "GET", "/capabilities")

    def prepare(self, scenario: dict):
        return self._typed(AckOut, "POST", "/scenario/prepare", scenario)

    def grant(self, user_id: str, doc_id: str):
        return self._typed(AckOut, "POST", "/permissions/grant", {"user_id": user_id, "doc_id": doc_id})

    def revoke(self, user_id: str, doc_id: str):
        return self._typed(AckOut, "POST", "/permissions/revoke", {"user_id": user_id, "doc_id": doc_id})

    def query(self, user_id: str, query: str):
        t0 = time.perf_counter()
        parsed, fields, prov = self._typed(QueryOut, "POST", "/query", {"user_id": user_id, "query": query})
        fields["latency_ms_measured"] = Evidence(round((time.perf_counter() - t0) * 1000, 2), "auditor_measured")
        return parsed, fields, prov

    def trace(self, request_id: str):
        return self._typed(TraceOut, "GET", f"/trace/{self._seg(request_id)}")

    def fault(self, name: str, enabled: bool):
        return self._typed(FaultOut, "POST", "/fault", {"name": name, "enabled": enabled})

    def oracle_authorization(self, user_id: str, document_ids: list[str]):
        return self._typed(AuthorizationSnapshotOut, "POST", "/oracle/authorization", body={
            "user_id": user_id, "document_ids": document_ids,
        })

    def reset(self, scenario_id: str | None = None):
        body = {"scenario_id": self._seg(scenario_id)} if scenario_id else {}
        return self._typed(ResetOut, "POST", "/reset", body)
