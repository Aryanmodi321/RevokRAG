"""SSRF controls for auditor -> target traffic.

Every request resolves the host, rejects the call if ANY resolved address is
loopback, private, link-local (cloud metadata lives there), CGNAT, multicast,
reserved or unspecified, and then pins the connection to the vetted address so
a second DNS answer cannot redirect it (rebinding). The only exception is an
explicit `host:port` dev allowlist, which is meant for local test targets.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlsplit

_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "169.254.0.0/16",
    "fd00:ec2::/32",            # AWS IMDS over IPv6
    "64:ff9b::/96",             # NAT64 well-known prefix (RFC 6052): could reach any IPv4
    "64:ff9b:1::/48",           # local-use NAT64 (RFC 8215)
    "::/96",                    # deprecated IPv4-compatible IPv6
    "2001::/32",                # Teredo tunnelling
    "2002::/16",                # 6to4: embeds an IPv4 address
    "fc00::/7", "fe80::/10", "fec0::/10")]
# Listed explicitly so the result does not depend on the Python version's
# ipaddress tables, which changed in 3.11 to 3.13.
METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}


class DestinationError(ValueError):
    pass


@dataclass(frozen=True)
class TargetURL:
    scheme: str
    host: str
    port: int
    base_path: str

    @property
    def url_host(self) -> str:
        """Host as it must appear in a URL or Host header (IPv6 literals bracketed)."""
        return f"[{self.host}]" if ":" in self.host else self.host

    @property
    def hostport(self) -> str:
        return f"{self.url_host}:{self.port}"

    def redacted(self) -> str:
        return f"{self.scheme}://{self.url_host}:{self.port}{self.base_path}"


def parse_target_url(url: str) -> TargetURL:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise DestinationError("only http and https targets are allowed")
    if parts.username or parts.password or "@" in parts.netloc:
        raise DestinationError("credentials must not be placed in the URL; use the token parameter")
    if parts.query or parts.fragment:
        raise DestinationError("target base URL must not carry a query string or fragment")
    if not parts.hostname:
        raise DestinationError("target URL has no host")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    host = parts.hostname.lower().rstrip(".")
    if "%" in host:
        raise DestinationError("scoped (zone id) IPv6 addresses are not allowed")
    return TargetURL(parts.scheme, host, port, parts.path.rstrip("/"))


def check_ip(ip: str) -> str | None:
    """Return why an address is blocked, or None if it is public."""
    addr = ipaddress.ip_address(ip.split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        else:
            for net in _EXTRA_BLOCKED:
                if net.version == 6 and addr in net:
                    return f"blocked range {net}"
    for name in ("is_loopback", "is_private", "is_link_local", "is_multicast", "is_reserved",
                 "is_unspecified", "is_site_local"):
        if getattr(addr, name, False):
            return name.removeprefix("is_")
    for net in _EXTRA_BLOCKED:
        if addr.version == net.version and addr in net:
            return f"blocked range {net}"
    return None


Resolver = Callable[[str, int], list[str]]


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


@dataclass
class DestinationPolicy:
    dev_allowlist: frozenset[str] = field(default_factory=frozenset)   # {"127.0.0.1:8900"}
    require_https: bool = True
    resolver: Resolver = system_resolver

    def vet(self, target: TargetURL) -> str:
        """Return the pinned IP to connect to, or raise DestinationError."""
        allowlisted = target.hostport in self.dev_allowlist
        if target.scheme != "https" and self.require_https and not allowlisted:
            raise DestinationError("plain http is only allowed for dev-allowlisted targets")
        if target.host in METADATA_HOSTS and not allowlisted:
            raise DestinationError("cloud metadata host is blocked")
        try:
            ips = self.resolver(target.host, target.port)
        except OSError as e:
            raise DestinationError(f"cannot resolve target host ({type(e).__name__})") from None
        if not ips:
            raise DestinationError("target host resolved to no addresses")
        if not allowlisted:
            for ip in ips:
                why = check_ip(ip)
                if why:
                    raise DestinationError(f"target resolves to a blocked address ({why})")
        return ips[0]
