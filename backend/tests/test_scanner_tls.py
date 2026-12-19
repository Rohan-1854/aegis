"""API -> scanner channel: TLS pinned to the internal CA, hostname checked, no redirects, fail
closed (chat.md Topic 2 B). Real handshakes against a local loopback server; no other traffic."""
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from app.core import scanner_client as sc
from app.core.config import get_settings
from tools.make_scanner_tls import make


class _Handler(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.seen.append((self.path, self.headers.get("X-Scanner-Token")))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://localhost:1/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def server(tmp_path):
    def start(names):
        ca, key, cert = make(names)
        (tmp_path / "ca.pem").write_bytes(ca)
        (tmp_path / "k.pem").write_bytes(key)
        (tmp_path / "c.pem").write_bytes(cert)
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        _Handler.seen = []
        return httpd.server_address[1], str(tmp_path / "ca.pem")

    servers = []
    yield start
    for s in servers:
        s.shutdown()
        s.server_close()
    sc._context.cache_clear()


def _configure(monkeypatch, url, ca="", env="development"):
    s = get_settings()
    monkeypatch.setattr(s, "scanner_url", url)
    monkeypatch.setattr(s, "scanner_ca_file", ca)
    monkeypatch.setattr(s, "scanner_token", "test-token")
    monkeypatch.setattr(s, "env", env)


def test_pinned_ca_and_matching_name_connect(server, monkeypatch):
    port, ca = server(["localhost"])
    _configure(monkeypatch, f"https://localhost:{port}", ca, env="production")
    with sc.scanner_client(5) as c:
        r = c.post("/enrich", json={})
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert _Handler.seen == [("/enrich", "test-token")]


def test_certificate_from_another_ca_is_refused_before_the_token_is_sent(server, monkeypatch, tmp_path):
    port, _ = server(["localhost"])
    other = tmp_path / "other-ca.pem"
    other.write_bytes(make(["localhost"])[0])
    _configure(monkeypatch, f"https://localhost:{port}", str(other))
    with sc.scanner_client(5) as c, pytest.raises(httpx.ConnectError):
        c.post("/enrich", json={})
    assert _Handler.seen == []


def test_certificate_for_another_name_is_refused(server, monkeypatch):
    port, ca = server(["scanner"])  # valid chain, but not for "localhost"
    _configure(monkeypatch, f"https://localhost:{port}", ca)
    with sc.scanner_client(5) as c, pytest.raises(httpx.ConnectError):
        c.post("/enrich", json={})
    assert _Handler.seen == []


def test_redirects_are_not_followed(server, monkeypatch):
    port, ca = server(["localhost"])
    _configure(monkeypatch, f"https://localhost:{port}", ca)
    with sc.scanner_client(5) as c:
        assert c.post("/redirect", json={}).status_code == 302
    assert _Handler.seen == [("/redirect", "test-token")]


@pytest.mark.parametrize("url,ca,env", [
    ("http://scanner:8100", "", "production"),   # plain HTTP outside development
    ("http://scanner:8100", "", "prod"),         # a typo in env doesn't turn TLS off
    ("https://scanner:8100", "", "production"),  # https without a pinned CA: no system-store fallback
    ("https://scanner:8100", "/nonexistent/ca.pem", "production"),
    ("ftp://scanner:8100", "", "development"),
])
def test_misconfiguration_fails_closed(monkeypatch, url, ca, env):
    _configure(monkeypatch, url, ca, env)
    with pytest.raises(sc.ScannerUnavailable):
        sc.scanner_client(5)


def test_every_scanner_caller_fails_closed(client, monkeypatch):
    """Site Scan, Scam Check and the breach range all go through scanner_client."""
    from app.modules.scamcheck.routes import run_online_checks
    from app.modules.sitescan import routes as site_routes
    from fastapi import HTTPException

    _configure(monkeypatch, "http://scanner:8100", env="production")
    with pytest.raises(HTTPException) as e:
        site_routes._scanner("/site-scan", {}, 5)
    assert e.value.status_code == 503
    assert run_online_checks({"domains": ["example.org"]}) == (None, {"checked": False, "reason": "unavailable"})
    from tests.test_vault_family import person
    person(client, "alice")
    assert client.get("/api/vault/breach/ABCDE").status_code == 503


@pytest.fixture
def real_scanner(tmp_path):
    """The actual scanner app behind uvicorn's TLS listener, the same --ssl-keyfile/--ssl-certfile
    options infra/docker-compose.yml uses. Loopback only."""
    import socket
    import time

    import uvicorn

    from scanner import main as scanner_main

    def start(names):
        ca, key, cert = make(names)
        for n, d in (("ca.pem", ca), ("server.key", key), ("server.crt", cert)):
            (tmp_path / n).write_bytes(d)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(
            scanner_main.app, host="127.0.0.1", port=port, log_level="warning",
            ssl_keyfile=str(tmp_path / "server.key"), ssl_certfile=str(tmp_path / "server.crt")))
        threading.Thread(target=server.run, daemon=True).start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started
        servers.append(server)
        return port, str(tmp_path / "ca.pem")

    servers = []
    yield start
    for s in servers:
        s.should_exit = True
    sc._context.cache_clear()


def test_real_scanner_over_tls(real_scanner, monkeypatch):
    port, ca = real_scanner(["localhost"])
    _configure(monkeypatch, f"https://localhost:{port}", ca, env="production")
    with sc.scanner_client(5) as c:
        assert c.get("/health").status_code == 200
        # The token reaches the real app: a valid token gets past _auth to request validation.
        assert c.post("/pwned-range", json={"prefix": "x"}).status_code == 422


def test_real_scanner_with_wrong_ca_or_name_is_refused(real_scanner, monkeypatch, tmp_path):
    port, _ = real_scanner(["scanner"])  # the Compose name, not "localhost"
    other = tmp_path / "other.pem"
    other.write_bytes(make(["localhost"])[0])
    for ca in (str(other), str(tmp_path / "ca.pem")):  # wrong CA; right CA but wrong name
        _configure(monkeypatch, f"https://localhost:{port}", ca, env="production")
        sc._context.cache_clear()
        with sc.scanner_client(5) as c, pytest.raises(httpx.ConnectError):
            c.get("/health")
