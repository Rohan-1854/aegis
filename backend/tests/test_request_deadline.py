"""Whole-request deadline in safe_request (slow-drip servers). Owned fixtures only: a loopback
server and a patched resolver; no other traffic."""
import socket
import threading
import time

import pytest

from scanner import netguard
from scanner.netguard import BlockedRequest


def _drip_server(status_and_headers: bytes, body: bytes, gap: float, header_lines: int = 0):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)

    def serve():
        c, _ = s.accept()
        try:
            c.recv(4096)
            c.sendall(status_and_headers)
            for i in range(header_lines):
                c.sendall(b"X-Drip-%d: a\r\n" % i)
                time.sleep(gap)
            c.sendall(b"\r\n")
            for b in body:
                c.sendall(bytes([b]))
                time.sleep(gap)
        except OSError:
            pass  # the client shut the connection down: the point of the test
        finally:
            c.close()
            s.close()

    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1]


@pytest.fixture
def loopback(monkeypatch):
    def point(port):
        monkeypatch.setattr(netguard, "resolve_public", lambda host, port, resolver=False: "127.0.0.1")
        monkeypatch.setattr(netguard, "validate_url", lambda u: ("http", "drip.test", port, "/"))
    return point


def _timed(**kw):
    t = time.monotonic()
    try:
        r = netguard.safe_request("http://drip.test/", max_redirects=0, **kw)
        return time.monotonic() - t, r
    except BlockedRequest as e:
        return time.monotonic() - t, e


def test_body_drip_ends_at_the_deadline(loopback):
    loopback(_drip_server(b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n", b"a" * 40, 0.2))
    took, r = _timed(timeout=1.0, deadline=1.0)
    assert isinstance(r, BlockedRequest) and str(r) == "deadline"
    assert took < 1.0 + 1.0 + 0.5  # deadline + timeout + slack; without the deadline: ~8 s


def test_header_drip_ends_at_the_deadline(loopback):
    loopback(_drip_server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", b"", 0.2, header_lines=40))
    took, r = _timed(timeout=1.0, deadline=1.0)
    assert isinstance(r, BlockedRequest) and str(r) == "deadline"
    assert took < 2.5


def test_close_delimited_body_cut_short_is_not_a_result(loopback):
    """No Content-Length: a shut-down read can end like a normal EOF. It must not become a body."""
    loopback(_drip_server(b"HTTP/1.1 200 OK\r\nConnection: close\r\n", b"a" * 40, 0.2))
    took, r = _timed(timeout=1.0, deadline=1.0)
    assert isinstance(r, BlockedRequest) and str(r) == "deadline"


def test_abandoned_scan_ends_an_open_connection(loopback):
    loopback(_drip_server(b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n", b"a" * 40, 0.2))
    stop = threading.Event()
    threading.Timer(0.5, stop.set).start()
    took, r = _timed(timeout=1.0, deadline=30.0, cancelled=stop.is_set)
    assert isinstance(r, BlockedRequest) and str(r) == "cancelled"
    assert took < 0.5 + 1.0 + 0.5


def test_prompt_response_is_unaffected(loopback):
    loopback(_drip_server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n", b"hello", 0.0))
    took, r = _timed(timeout=1.0, deadline=1.0)
    assert r.status == 200 and r.body == b"hello"
