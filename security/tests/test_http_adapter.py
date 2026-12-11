"""Security controls of the generic HTTP target adapter (offline, mock transport)."""
import json
import logging

import httpx
import pytest

from revokrag_security.adapters import (BlockedDestination, DestinationPolicy, HttpTargetAdapter,
                                        MalformedResponse, RedirectRefused, ResponseTooLarge,
                                        TargetTimeout, check_ip, parse_target_url)
from revokrag_security.adapters.netguard import DestinationError

PUBLIC = "93.184.215.14"
TOKEN = "s3cret-token-value"


def resolver_for(*ips):
    return lambda host, port: list(ips)


def adapter(handler, url="https://rag.example.com", ips=(PUBLIC,), **kw):
    policy = kw.pop("policy", None) or DestinationPolicy(resolver=resolver_for(*ips))
    return HttpTargetAdapter(url, TOKEN, policy=policy, transport=httpx.MockTransport(handler), **kw)


def raw(status, data: bytes, ctype="application/json", headers=None):
    # A streamed body, as on a real connection (MockTransport's json= is pre-read).
    return httpx.Response(status, headers={"content-type": ctype, **(headers or {})},
                          stream=httpx.ByteStream(data))


def ok_json(body, status=200):
    return lambda req: raw(status, json.dumps(body).encode())


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "169.254.169.254",
                                "100.64.0.1", "0.0.0.0", "::1", "::ffff:127.0.0.1", "fe80::1",
                                "fd00:ec2::254", "224.0.0.1"])
def test_blocked_addresses(ip):
    assert check_ip(ip) is not None


@pytest.mark.parametrize("ip", ["8.8.8.8", PUBLIC, "2606:4700:4700::1111"])
def test_public_addresses_allowed(ip):
    assert check_ip(ip) is None


@pytest.mark.parametrize("url", ["https://user:pw@rag.example.com", "https://rag.example.com/?token=x",
                                 "ftp://rag.example.com", "file:///etc/passwd", "https://rag.example.com/#f"])
def test_bad_urls_rejected(url):
    with pytest.raises(DestinationError):
        parse_target_url(url)


@pytest.mark.parametrize("ips", [("127.0.0.1",), ("169.254.169.254",), (PUBLIC, "10.0.0.5")])
def test_private_resolution_blocked_before_any_request(ips):
    calls = []
    a = adapter(lambda r: calls.append(r) or raw(200, b'{"status": "ok"}'), ips=ips)
    with pytest.raises(BlockedDestination):
        a.health()
    assert calls == []


def test_metadata_hostname_blocked():
    a = adapter(ok_json({"status": "ok"}), url="https://metadata.google.internal")
    with pytest.raises(BlockedDestination):
        a.health()


def test_plain_http_needs_dev_allowlist():
    with pytest.raises(BlockedDestination):
        adapter(ok_json({"status": "ok"}), url="http://rag.example.com").health()
    pol = DestinationPolicy(dev_allowlist=frozenset({"127.0.0.1:8900"}), resolver=resolver_for("127.0.0.1"))
    a = adapter(ok_json({"status": "ok"}), url="http://127.0.0.1:8900", policy=pol)
    assert a.health()[0].status == "ok"
    # allowlist is exact host:port, another port on loopback stays blocked
    with pytest.raises(BlockedDestination):
        adapter(ok_json({"status": "ok"}), url="http://127.0.0.1:8901", policy=pol).health()


def test_connection_pinned_to_vetted_ip_with_host_and_sni():
    seen = {}

    def h(req):
        seen.update(host=req.url.host, hdr=req.headers["host"], sni=req.extensions.get("sni_hostname"),
                    auth=req.headers.get("authorization"), url=str(req.url))
        return raw(200, b'{"status": "ok"}')
    adapter(h).health()
    assert seen["host"] == PUBLIC and seen["hdr"] == "rag.example.com" and seen["sni"] == "rag.example.com"
    assert seen["auth"] == f"Bearer {TOKEN}" and TOKEN not in seen["url"]


def test_redirect_refused_and_not_followed():
    calls = []

    def h(req):
        calls.append(str(req.url))
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data"})
    with pytest.raises(RedirectRefused):
        adapter(h).health()
    assert len(calls) == 1


def test_response_size_cap():
    big = json.dumps({"status": "ok", "pad": "x" * 50_000}).encode()
    a = adapter(lambda r: raw(200, big),
                max_response_bytes=4096)
    with pytest.raises(ResponseTooLarge):
        a.health()


def test_timeout_mapped():
    def h(req):
        raise httpx.ReadTimeout("slow", request=req)
    with pytest.raises(TargetTimeout):
        adapter(h).health()


def test_non_json_and_schema_violations():
    with pytest.raises(MalformedResponse):
        adapter(lambda r: raw(200, b"<html>", "text/html")).health()
    with pytest.raises(MalformedResponse):
        adapter(ok_json({"no_status": 1})).health()
    with pytest.raises(MalformedResponse):
        adapter(ok_json([1, 2])).health()


def test_token_never_logged_or_in_repr(caplog):
    caplog.set_level(logging.DEBUG)
    a = adapter(ok_json({"status": "ok"}))
    a.health()
    assert TOKEN not in repr(a) and TOKEN not in caplog.text


def test_every_query_field_has_provenance():
    a = adapter(ok_json({"request_id": "r1", "answer": "hi", "source_doc_ids": ["d"], "latency_ms": 3}))
    parsed, fields, prov = a.query("u", "q")
    assert parsed.answer == "hi"
    for name, ev in fields.items():
        if name == "latency_ms_measured":
            assert ev.origin == "auditor_measured"
        else:
            assert ev.origin == "target_reported" and ev.provenance == prov
    assert prov.path == "/query" and prov.status == 200 and len(prov.body_sha256) == 64
    assert TOKEN not in json.dumps(fields["answer"].to_dict())


def test_unsafe_trace_id_rejected():
    from revokrag_security.adapters import AdapterError
    with pytest.raises(AdapterError):
        adapter(ok_json({})).trace("../../admin")
