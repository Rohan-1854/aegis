import ipaddress
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from scanner import intel, netguard
from scanner.netguard import BlockedRequest, FetchResult, Hop, is_public_ip, safe_request


# ------------------------------------------------------------------ SSRF guard
@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
    "100.64.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "224.0.0.1", "198.18.0.5",
])
def test_private_and_special_ips_blocked(ip):
    assert not is_public_ip(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_ips_allowed(ip):
    assert is_public_ip(ipaddress.ip_address(ip))


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/",
    "http://2130706433/",          # 127.0.0.1 as a decimal integer
    "http://0x7f000001/",          # ... as hex
    "http://example.com:22/",      # disallowed port
    "http://user:pass@example.com/",
    "file:///etc/passwd",
    "gopher://example.com/",
])
def test_dangerous_urls_refused(url):
    with pytest.raises(BlockedRequest):
        safe_request(url)


class _Redirector(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(302)
        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        self.end_headers()

    do_GET = do_HEAD

    def log_message(self, *a):
        pass


def test_redirect_to_metadata_ip_is_blocked(monkeypatch):
    """A public-looking page redirecting to the cloud metadata service must be stopped."""
    srv = HTTPServer(("127.0.0.1", 0), _Redirector)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Pretend 127.0.0.1 is public so we can reach our fake server, and allow its port.
        monkeypatch.setattr(netguard, "is_public_ip", lambda ip: str(ip) == "127.0.0.1")
        monkeypatch.setattr(netguard, "ALLOWED_PORTS", {port})
        with pytest.raises(BlockedRequest, match="non-public|port"):
            safe_request(f"http://127.0.0.1:{port}/start", method="HEAD")
    finally:
        srv.shutdown()


# ------------------------------------------------------------------ intel
def test_short_link_expansion_stops_before_destination():
    calls = []

    def fake_fetch(url, **kw):
        calls.append(url)
        follow_if = kw["follow_if"]
        assert not follow_if("https://evil-login.xyz/victim-id-123")  # destination is never visited
        return FetchResult(hops=[Hop(url, 301, "https://evil-login.xyz/victim-id-123")],
                           final_url="https://evil-login.xyz/victim-id-123", status=301, stopped_reason="not_followed")

    out = intel.expand_short_link("https://bit.ly/abc", fetch=fake_fetch)
    assert out["destination"] == "https://evil-login.xyz/victim-id-123"
    assert calls == ["https://bit.ly/abc"]


def test_non_shortener_is_never_fetched():
    def boom(*a, **kw):
        raise AssertionError("must not fetch")

    assert intel.expand_short_link("https://evil.xyz/x", fetch=boom)["error"] == "not_a_shortener"


def test_rdap_parsing():
    body = json.dumps({
        "events": [{"eventAction": "registration", "eventDate": "2020-01-15T10:00:00Z"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}],
    }).encode()
    out = intel.domain_age("rdap-test-example.com", fetch=lambda url, **kw: FetchResult(status=200, body=body))
    assert out["created"] == "2020-01-15"
    assert out["age_days"] > 365
    assert out["registrar"] == "Example Registrar"


# ------------------------------------------------------------------ worker API
def test_worker_requires_token(monkeypatch):
    from scanner import main

    monkeypatch.setattr(main, "TOKEN", "s3cret")
    c = TestClient(main.app)
    assert c.post("/enrich", json={}).status_code == 401
    assert c.post("/enrich", json={}, headers={"X-Scanner-Token": "wrong"}).status_code == 401
    assert c.post("/enrich", json={}, headers={"X-Scanner-Token": "s3cret"}).status_code == 200


def test_worker_fails_closed_without_token(monkeypatch):
    from scanner import main

    monkeypatch.setattr(main, "TOKEN", "")
    c = TestClient(main.app)
    assert c.post("/enrich", json={}, headers={"X-Scanner-Token": ""}).status_code == 401


def test_worker_limits_input_size(monkeypatch):
    from scanner import main

    monkeypatch.setattr(main, "TOKEN", "t")
    c = TestClient(main.app)
    r = c.post("/enrich", json={"domains": [f"d{i}.com" for i in range(11)]}, headers={"X-Scanner-Token": "t"})
    assert r.status_code == 422


def test_pwned_range_sends_only_prefix_with_padding():
    seen = {}

    def fake(url, **kw):
        seen["url"], seen["headers"] = url, kw.get("headers")
        return FetchResult(status=200, body=b"0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n")

    out = intel.pwned_range("21BD1", fetch=fake)
    assert seen["url"] == "https://api.pwnedpasswords.com/range/21BD1"
    assert seen["headers"] == {"Add-Padding": "true"}
    assert out.splitlines()[0] == "0018A45C4D1DEF81644B54AB7F969B88D65:3"


@pytest.mark.parametrize("prefix", ["21bd1", "21BD", "21BD12", "../x"])
def test_pwned_range_rejects_bad_prefix(prefix):
    with pytest.raises(BlockedRequest):
        intel.pwned_range(prefix, fetch=lambda *a, **k: None)


def test_pwned_range_rejects_unexpected_body():
    with pytest.raises(BlockedRequest):
        intel.pwned_range("21BD1", fetch=lambda *a, **k: FetchResult(status=200, body=b"<html>captive portal</html>"))
