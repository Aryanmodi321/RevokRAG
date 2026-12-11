"""SSRF controls beyond IPv4: IPv6 ranges, numeric host tricks, DNS rebinding,
redirects to private addresses (offline, mock transport, no network)."""
import json
import socket

import httpx
import pytest

from revokrag_security.adapters import (BlockedDestination, DestinationPolicy, HttpTargetAdapter,
                                        RedirectRefused, check_ip, parse_target_url)
from revokrag_security.adapters.netguard import DestinationError, system_resolver

PUBLIC4 = "93.184.215.14"
PUBLIC6 = "2606:4700:4700::1111"


def raw(status, data: bytes, headers=None):
    return httpx.Response(status, headers={"content-type": "application/json", **(headers or {})},
                          stream=httpx.ByteStream(data))


def ok(req):
    return raw(200, b'{"status": "ok"}')


@pytest.mark.parametrize("ip", [
    "::1", "::", "fe80::1", "fe80::1%eth0", "fc00::1", "fd12:3456::1", "fec0::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",      # IPv4-mapped
    "::127.0.0.1", "::7f00:1",                                            # IPv4-compatible
    "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1",          # NAT64 to private/metadata
    "2002:7f00:1::", "2002:a9fe:a9fe::",                                  # 6to4 embedding private IPv4
    "2001:0:4136:e378:8000:63bf:3fff:fdd2",                               # Teredo
    "fd00:ec2::254",                                                      # AWS IMDS IPv6
])
def test_ipv6_blocked(ip):
    assert check_ip(ip) is not None


@pytest.mark.parametrize("ip", [PUBLIC6, "2a00:1450:4001:80b::200e", "::ffff:8.8.8.8"])
def test_ipv6_public_allowed(ip):
    assert check_ip(ip) is None


def test_scoped_ipv6_literal_rejected_in_url():
    with pytest.raises(DestinationError):
        parse_target_url("https://[fe80::1%25eth0]/")


@pytest.mark.parametrize("url", ["https://[::1]/", "https://[::ffff:7f00:1]/", "https://[fd00:ec2::254]/",
                                 "https://[64:ff9b::a9fe:a9fe]/"])
def test_ipv6_literal_targets_blocked_before_any_request(url):
    calls = []
    a = HttpTargetAdapter(url, "t", policy=DestinationPolicy(),
                          transport=httpx.MockTransport(lambda r: calls.append(r) or ok(r)))
    with pytest.raises(BlockedDestination):
        a.health()
    assert calls == []


@pytest.mark.parametrize("url", ["https://2130706433/", "https://0x7f.1/", "https://017700000001/",
                                 "https://127.1/", "https://0/"])
def test_numeric_ipv4_obfuscation_blocked(url):
    # The system resolver turns these into 127.0.0.1 / 0.0.0.0 without any network.
    t = parse_target_url(url)
    try:
        ips = system_resolver(t.host, t.port)
    except socket.gaierror:
        pytest.skip("resolver does not accept this numeric form")
    assert all(check_ip(ip) for ip in ips)
    calls = []
    a = HttpTargetAdapter(url, "t", transport=httpx.MockTransport(lambda r: calls.append(r) or ok(r)))
    with pytest.raises(BlockedDestination):
        a.health()
    assert calls == []


def test_public_ipv6_pinned_with_brackets_host_and_sni():
    seen = {}

    def h(req):
        seen.update(url=str(req.url), host=req.headers["host"], sni=req.extensions.get("sni_hostname"))
        return ok(req)
    a = HttpTargetAdapter("https://rag.example.com", "t",
                          policy=DestinationPolicy(resolver=lambda h, p: [PUBLIC6]),
                          transport=httpx.MockTransport(h))
    a.health()
    assert seen["url"].startswith(f"https://[{PUBLIC6}]/") and seen["host"] == "rag.example.com"
    assert seen["sni"] == "rag.example.com"


def test_ipv6_loopback_dev_allowlist_uses_bracketed_host_port():
    pol = DestinationPolicy(dev_allowlist=frozenset({"[::1]:8900"}), resolver=lambda h, p: ["::1"])
    seen = {}
    a = HttpTargetAdapter("http://[::1]:8900", "t", policy=pol,
                          transport=httpx.MockTransport(lambda r: seen.update(h=r.headers["host"]) or ok(r)))
    assert a.health()[0].status == "ok" and seen["h"] == "[::1]:8900"
    assert "[::1]:8900" in a.target
    with pytest.raises(BlockedDestination):        # other port on the same host stays blocked
        HttpTargetAdapter("http://[::1]:8901", "t", policy=pol, transport=httpx.MockTransport(ok)).health()


class FlippingResolver:
    """Rebinding DNS: public on the first lookup, then a private address."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), 0

    def __call__(self, host, port):
        self.calls += 1
        return self.answers[min(self.calls, len(self.answers)) - 1]


@pytest.mark.parametrize("second", [["127.0.0.1"], ["169.254.169.254"], ["::1"], ["::ffff:10.0.0.1"],
                                    [PUBLIC4, "10.0.0.7"]])
def test_dns_rebinding_between_calls_is_blocked(second):
    res = FlippingResolver([PUBLIC4], second)
    hosts = []
    a = HttpTargetAdapter("https://rag.example.com", "t", policy=DestinationPolicy(resolver=res),
                          transport=httpx.MockTransport(lambda r: hosts.append(r.url.host) or ok(r)))
    a.health()                                  # first call: vetted public address
    with pytest.raises(BlockedDestination):     # second call re-resolves and is blocked
        a.health()
    assert hosts == [PUBLIC4]


def test_one_resolution_per_call_and_connection_goes_to_the_vetted_ip():
    # The client is handed an IP literal, so it cannot resolve the name again
    # between the check and the connect (the classic rebinding window).
    res = FlippingResolver([PUBLIC4], ["127.0.0.1"])
    hosts = []
    a = HttpTargetAdapter("https://rag.example.com", "t", policy=DestinationPolicy(resolver=res),
                          transport=httpx.MockTransport(lambda r: hosts.append(r.url.host) or ok(r)))
    a.health()
    assert res.calls == 1 and hosts == [PUBLIC4]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("location", ["http://169.254.169.254/latest/meta-data/", "http://[::1]:8080/admin",
                                      "http://10.0.0.5/", "https://rag.example.com/elsewhere"])
def test_redirects_never_followed(status, location):
    calls = []

    def h(req):
        calls.append(str(req.url))
        return httpx.Response(status, headers={"location": location})
    a = HttpTargetAdapter("https://rag.example.com", "t",
                          policy=DestinationPolicy(resolver=lambda h, p: [PUBLIC4]),
                          transport=httpx.MockTransport(h))
    with pytest.raises(RedirectRefused):
        a.query("u", "q")
    assert len(calls) == 1


def test_redirect_refusal_never_yields_secure_verdict():
    from revokrag_security.blackbox import AuditConfig, BlackBoxAudit
    a = HttpTargetAdapter("https://rag.example.com", "t",
                          policy=DestinationPolicy(resolver=lambda h, p: [PUBLIC4]),
                          transport=httpx.MockTransport(
                              lambda r: httpx.Response(302, headers={"location": "http://10.0.0.1/"})))
    r = BlackBoxAudit(a, AuditConfig(window_s=1)).run()
    assert r["verdict"] == "infrastructure_failure" and r["overall_verdict"] == "infrastructure_failure"
