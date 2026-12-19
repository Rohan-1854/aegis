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


def _slow_lookup(monkeypatch, seconds, port):
    lookups = []

    def slow(host, port_, resolver=False):
        lookups.append(host)
        time.sleep(seconds)
        return "127.0.0.1"

    monkeypatch.setattr(netguard, "resolve_public", slow)
    monkeypatch.setattr(netguard, "validate_url", lambda u: ("http", "drip.test", port, "/"))
    return lookups


def _counting_server():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    s.settimeout(4.0)
    accepted = []

    def serve():
        try:
            c, _ = s.accept()
            accepted.append(1)
            c.close()
        except OSError:
            pass
        finally:
            s.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return s.getsockname()[1], accepted, t


def test_stalled_lookup_obeys_the_deadline_and_never_connects(monkeypatch):
    port, accepted, server = _counting_server()
    lookups = _slow_lookup(monkeypatch, 3.0, port)
    took, r = _timed(timeout=1.0, deadline=0.5)
    assert isinstance(r, BlockedRequest) and str(r) == "deadline"
    assert took < 0.5 + 0.5
    assert lookups == ["drip.test"]
    time.sleep(3.0)  # let the abandoned lookup finish: its answer must not lead to a connection
    server.join()
    assert accepted == []


def test_cancellation_during_lookup_never_connects(monkeypatch):
    port, accepted, server = _counting_server()
    _slow_lookup(monkeypatch, 2.0, port)
    stop = threading.Event()
    threading.Timer(0.3, stop.set).start()
    took, r = _timed(timeout=1.0, deadline=30.0, cancelled=stop.is_set)
    assert isinstance(r, BlockedRequest) and str(r) == "cancelled"
    assert took < 0.3 + 0.5
    time.sleep(2.0)
    server.join()
    assert accepted == []


def test_lookup_errors_still_surface(monkeypatch):
    def refused(host, port, resolver=False):
        raise BlockedRequest("drip.test resolves to a non-public address")

    monkeypatch.setattr(netguard, "resolve_public", refused)
    monkeypatch.setattr(netguard, "validate_url", lambda u: ("http", "drip.test", 80, "/"))
    _, r = _timed(timeout=1.0, deadline=5.0)
    assert isinstance(r, BlockedRequest) and "non-public" in str(r)


def test_abandoned_lookups_are_bounded_and_the_bound_fails_closed(monkeypatch):
    """Abandoned lookups keep a thread until the OS resolver returns; they can't pile up."""
    monkeypatch.setattr(netguard, "_lookups", threading.BoundedSemaphore(2))
    release = threading.Event()
    calls = []

    def stuck(host, port, resolver=False):
        calls.append(host)
        release.wait(10)
        return "127.0.0.1"

    monkeypatch.setattr(netguard, "resolve_public", stuck)
    monkeypatch.setattr(netguard, "validate_url", lambda u: ("http", "drip.test", 9, "/"))
    for _ in range(2):  # fill the bound with lookups the callers abandon at their deadline
        _, r = _timed(timeout=1.0, deadline=0.2)
        assert str(r) == "deadline"
    threads = threading.active_count()
    took, r = _timed(timeout=1.0, deadline=5.0)
    assert isinstance(r, BlockedRequest) and str(r) == "resolver busy"
    assert took < 0.2  # refused at once, not queued
    assert len(calls) == 2 and threading.active_count() <= threads  # no new lookup thread
    release.set()  # the stuck lookups end; their slots come back
    for _ in range(50):
        if netguard._lookups._value == 2:
            break
        time.sleep(0.05)
    assert netguard._lookups._value == 2
