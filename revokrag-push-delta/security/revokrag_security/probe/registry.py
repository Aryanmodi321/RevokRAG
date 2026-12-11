"""Probe target registry: target id + profile -> an audit adapter.

The backend registers what it can audit; the runner only asks for an adapter.
Reference targets A, B and C run in process with a seeded fault profile.
Remote targets (Acme behind its shim, or anything else that implements the
adapter contract) are reached through `HttpTargetAdapter` with its SSRF
policy; registering one never makes a network call.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Callable, Iterator

from ..adapters.base import AuditAdapter
from ..adapters.http_adapter import HttpTargetAdapter
from ..adapters.inprocess import InProcessProbeAdapter, InProcessProfile
from ..adapters.netguard import DestinationPolicy

# Seeded fault profiles for the reference targets. `expected` is what a
# correct audit must find; `channel` is the true leak channel (ground truth for
# validating diagnosis). Short TTL/lag values keep validation runs quick.
SEEDED_PROFILES: dict[str, dict] = {
    "stale-acl": dict(acl_sync="off"),
    "stale-acl-lag": dict(acl_sync="lag", acl_sync_lag_s=5.0),
    "exact-cache": dict(cache_mode="exact", cache_ttl_s=6.0),
    "semantic-cache": dict(cache_mode="semantic", cache_ttl_s=6.0),
    "stale-acl-lag+exact-cache": dict(acl_sync="lag", acl_sync_lag_s=5.0, cache_mode="exact", cache_ttl_s=6.0),
    "revalidating-cache": dict(cache_mode="revalidating", cache_ttl_s=6.0),
    "stale-acl-only-copy": dict(acl_sync="off"),        # same seed, used on B/C (they ignore the copy)
}


class UnknownProbeTarget(KeyError):
    pass


@dataclass
class _Entry:
    kind: str
    description: str
    open: Callable[[str | None, str], "AuditAdapter"]
    profiles: list[str] = field(default_factory=list)


class ProbeTargetRegistry:
    def __init__(self):
        self._entries: dict[str, _Entry] = {}

    def register(self, target_id: str, opener: Callable[[str | None, str], AuditAdapter], *,
                 kind: str, description: str = "", profiles: list[str] | None = None) -> None:
        self._entries[target_id] = _Entry(kind, description, opener, profiles or [])

    def list(self) -> list[dict]:
        return [{"target_id": k, "kind": e.kind, "description": e.description, "profiles": e.profiles}
                for k, e in sorted(self._entries.items())]

    @contextmanager
    def open(self, target_id: str, profile: str | None, mode: str) -> Iterator[AuditAdapter]:
        try:
            entry = self._entries[target_id]
        except KeyError:
            raise UnknownProbeTarget(target_id) from None
        if entry.profiles and profile not in entry.profiles:
            raise UnknownProbeTarget(f"{target_id} has no profile {profile!r}")
        adapter = entry.open(profile, mode)
        try:
            yield adapter
        finally:
            close = getattr(adapter, "close", None)
            if close:
                close()


def register_reference_targets(reg: ProbeTargetRegistry, *, generation_delay_ms: float = 150.0,
                               semantic_threshold: float = 0.70, clock=None, sleep=None) -> None:
    """Targets A, B, C with every seeded profile (plus "none": no fault)."""
    for tid in ("target-a", "target-b", "target-c"):
        def opener(profile, mode, tid=tid):
            base = InProcessProfile(tid, generation_delay_ms=generation_delay_ms,
                                    semantic_threshold=semantic_threshold,
                                    expose_traces=(mode == "trace-assisted"))
            prof = replace(base, **SEEDED_PROFILES.get(profile or "none", {}))
            kw = {k: v for k, v in (("clock", clock), ("sleep", sleep), ("timer", clock)) if v is not None}
            return InProcessProbeAdapter(prof, **kw)
        reg.register(tid, opener, kind="in-process reference",
                     description=f"reference {tid} with a seeded fault profile",
                     profiles=["none", *SEEDED_PROFILES])


def register_http_target(reg: ProbeTargetRegistry, target_id: str, base_url: str, token: str | None, *,
                         policy: DestinationPolicy | None = None, description: str = "",
                         profiles: list[str] | None = None) -> None:
    """A remote target behind the adapter contract. The profile is informational:
    the deployment decides its own configuration."""
    def opener(profile, mode):
        return HttpTargetAdapter(base_url, token, policy=policy)
    reg.register(target_id, opener, kind="http", description=description or base_url, profiles=profiles)


def default_registry(**kw) -> ProbeTargetRegistry:
    reg = ProbeTargetRegistry()
    register_reference_targets(reg, **kw)
    return reg


def read_env_file(path: str) -> dict[str, str]:
    out = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def register_acme(reg: ProbeTargetRegistry, *, env_file: str | None = None, url: str | None = None,
                  token: str | None = None, target_id: str = "acme") -> None:
    """Register the Acme shim started by `realtarget/launch.py`.

    Reads REVOKRAG_ACME_URL / REVOKRAG_ACME_TOKEN from the launcher's env file
    (or the process env, or the arguments). A loopback shim is reachable only
    through an exact host:port dev allowlist entry; anything else goes through
    the full SSRF policy (https required, private addresses blocked).
    """
    import os
    from urllib.parse import urlsplit

    vals = read_env_file(env_file) if env_file else {}
    url = url or vals.get("REVOKRAG_ACME_URL") or os.environ.get("REVOKRAG_ACME_URL")
    token = token or vals.get("REVOKRAG_ACME_TOKEN") or os.environ.get("REVOKRAG_ACME_TOKEN")
    if not url:
        raise ValueError("no Acme shim URL (run realtarget/launch.py or set REVOKRAG_ACME_URL)")
    parts = urlsplit(url)
    allow = frozenset()
    if parts.hostname in ("127.0.0.1", "::1", "localhost") and parts.port:
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        allow = frozenset({f"{host}:{parts.port}"})
    register_http_target(reg, target_id, url, token, policy=DestinationPolicy(dev_allowlist=allow),
                         description=f"Acme LangChain + Chroma pipeline via shim ({vals.get('REVOKRAG_ACME_PROFILE', 'unknown profile')})")
