"""Per-destination connection budget in the scanner (Topic 3, layer B; chat.md #31-#34).

Owned fixtures only: fake clock, fake DNS and fake fetchers; no live requests."""
import json
import socket
import threading

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.db import AuditEvent, SessionLocal
from app.modules.sitescan import routes as site_routes
from scanner import main as scanner_main
from scanner import netguard, sitescan
from scanner.netguard import BlockedRequest, BudgetExceeded, ConnectionBudget, FetchResult
from tests.conftest import ORIGIN
from tests.test_sitescan import fake_result
from tests.test_vault_family import person


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_per_host_cap_and_window():
    clock = Clock()
    b = ConnectionBudget(per_host=3, targets_limit=100, window=60, clock=clock)
    for _ in range(3):
        b.take("victim.test")
    with pytest.raises(BudgetExceeded):
        b.take("VICTIM.test.")  # same host after normalisation
    b.take("other.test")  # other hosts unaffected
    clock.t += 60.1
    b.take("victim.test")  # window slid


def test_destination_total_cap():
    b = ConnectionBudget(per_host=10, targets_limit=4, window=60, clock=Clock())
    for i in range(4):
        b.take(f"h{i}.test")
    with pytest.raises(BudgetExceeded):
        b.take("fresh.test")


def test_resolver_allowance_is_bounded_and_scoped():
    b = ConnectionBudget(per_host=2, targets_limit=100, resolver_limit=3, overall_limit=100, window=60, clock=Clock())
    for _ in range(3):
        b.take("cloudflare-dns.com", resolver=True)
    with pytest.raises(BudgetExceeded):
        b.take("cloudflare-dns.com", resolver=True)  # our own lookups are capped too
    # The same host as a user target or redirect is an ordinary destination with ordinary limits.
    b.take("cloudflare-dns.com")
    b.take("cloudflare-dns.com")
    with pytest.raises(BudgetExceeded):
        b.take("cloudflare-dns.com")
    with pytest.raises(BlockedRequest):
        b.take("victim.test", resolver=True)  # the allowance can't be claimed for another host


def test_overall_ceiling_covers_resolver_lookups():
    b = ConnectionBudget(per_host=10, targets_limit=10, resolver_limit=10, overall_limit=3, window=60, clock=Clock())
    b.take("cloudflare-dns.com", resolver=True)
    b.take("cloudflare-dns.com", resolver=True)
    b.take("victim.test")
    with pytest.raises(BudgetExceeded):
        b.take("other.test")
    with pytest.raises(BudgetExceeded):
        b.take("cloudflare-dns.com", resolver=True)


def test_redirect_from_resolver_is_an_ordinary_target(monkeypatch):
    b = ConnectionBudget(per_host=10, targets_limit=10, resolver_limit=10, overall_limit=10, window=60, clock=Clock())
    monkeypatch.setattr(netguard, "BUDGET", b)
    seen = []

    def fake_resolve(host, port, *, resolver=False):
        seen.append((host, resolver))
        raise BlockedRequest("stop before any socket")  # we only inspect how the hop is charged

    monkeypatch.setattr(netguard, "resolve_public", fake_resolve)
    with pytest.raises(BlockedRequest):
        netguard.safe_request("https://cloudflare-dns.com/dns-query?name=x", resolver=True)
    assert seen == [("cloudflare-dns.com", True)]


def test_host_table_is_bounded_and_never_evicts_live_budgets():
    clock = Clock()
    b = ConnectionBudget(per_host=2, targets_limit=1000, window=60, max_hosts=3, clock=clock)
    for h in ("a.test", "b.test", "c.test"):
        b.take(h)
    with pytest.raises(BudgetExceeded):
        b.take("d.test")  # table full of live budgets: fail closed
    b.take("a.test")  # existing hosts still work
    with pytest.raises(BudgetExceeded):
        b.take("a.test")  # and keep their count
    clock.t += 61
    b.take("d.test")  # expired entries reclaimed
    assert len(b._hosts) <= 3


def test_charged_before_dns_or_connect(monkeypatch):
    monkeypatch.setattr(netguard, "BUDGET", ConnectionBudget(per_host=1, targets_limit=10, window=60, clock=Clock()))
    looked_up = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: looked_up.append(a[0]) or
                        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))])
    assert netguard.resolve_public("victim.test", 443) == "93.184.215.14"
    with pytest.raises(BudgetExceeded):
        netguard.safe_request("https://victim.test/")  # e.g. a redirect target on its second visit
    assert looked_up == ["victim.test"]  # refused before any DNS or socket work


def _spent(*a, **k):
    raise BudgetExceeded("per-host connection budget spent")


def test_spent_budget_is_never_read_as_nothing_there():
    with pytest.raises(BudgetExceeded):
        sitescan.exposure_checks("victim.test", fetch=_spent)  # not "no exposed files"
    with pytest.raises(BudgetExceeded):
        sitescan.security_txt_check("victim.test", fetch=_spent)
    with pytest.raises(BudgetExceeded):
        sitescan.verify("victim.test", "t" * 32, fetch=_spent, dns_lookup=lambda *a: [])  # not "no proof"


def test_scan_fails_whole_when_budget_is_spent(monkeypatch):
    monkeypatch.setattr(sitescan, "tls_probe", _spent)
    monkeypatch.setattr(sitescan, "doh", lambda name, rtype: [])
    with pytest.raises(BudgetExceeded):
        sitescan.run("victim.test", deep=False)


def test_scanner_api_answers_429(monkeypatch):
    monkeypatch.setattr(scanner_main, "TOKEN", "test-token")
    monkeypatch.setattr(sitescan, "run", _spent)
    monkeypatch.setattr(sitescan, "verify", _spent)
    c = TestClient(scanner_main.app)
    h = {"X-Scanner-Token": "test-token"}
    assert c.post("/site-scan", json={"host": "victim.test", "deep": False}, headers=h).status_code == 429
    assert c.post("/site-verify", json={"host": "victim.test", "token": "t" * 32}, headers=h).status_code == 429


# ------------------------------------------------------------------ API side: deferral, nothing stored, proof kept
def _api(client, monkeypatch, verify_code, scan_code):
    replies = {"/site-verify": verify_code, "/site-scan": scan_code}

    def handler(request):
        code = replies[request.url.path]
        if code == 200:
            if request.url.path == "/site-verify":
                return httpx.Response(200, json={"method": "dns"})
            b = json.loads(request.content)
            return httpx.Response(200, json=fake_result(b["host"], b["deep"]))
        return httpx.Response(code, json={"detail": "budget"})

    monkeypatch.setattr(site_routes, "_transport", httpx.MockTransport(handler))
    monkeypatch.setattr(site_routes.get_settings(), "scanner_url", "http://scanner.test")
    monkeypatch.setattr(site_routes, "MIN_INTERVAL", site_routes.timedelta(0))
    return replies


def test_interactive_scan_over_budget_keeps_last_report(client, monkeypatch):
    replies = _api(client, monkeypatch, 200, 200)
    person(client, "alice")
    sid = client.post("/api/sites", json={"host": "owned.example.org"}, headers=ORIGIN).json()["id"]
    assert client.post(f"/api/sites/{sid}/verify", headers=ORIGIN).json()["verified"]
    first = client.post(f"/api/sites/{sid}/scan", headers=ORIGIN).json()
    replies["/site-verify"] = replies["/site-scan"] = 429
    for _ in range(3):  # more than the 2 absent proofs that would un-verify
        r = client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
        assert r.status_code == 429 and r.json()["detail"] == site_routes.BUSY
    assert client.get("/api/sites").json()[0]["verified"] is True  # a blocked proof is never proof loss
    assert client.get(f"/api/sites/{sid}/report").json()["id"] == first["id"]  # last completed report kept


def test_scheduled_rescan_is_deferred_and_visible(client, monkeypatch, worker_login):
    from app.modules.alerts import worker
    from app.modules.sitescan.models import SiteScan

    replies = _api(client, monkeypatch, 200, 200)
    uid, _ = person(client, "alice")
    sid = client.post("/api/sites", json={"host": "owned.example.org"}, headers=ORIGIN).json()["id"]
    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
    replies["/site-verify"] = replies["/site-scan"] = 429
    monkeypatch.setattr(worker, "RESCAN_EVERY", site_routes.timedelta(0))
    with SessionLocal(bind=worker_login) as db:
        worker.rescan_sites(db)
    with SessionLocal() as db:
        assert db.query(SiteScan).filter(SiteScan.site_id == sid).count() == 1  # nothing new stored
        assert db.query(AuditEvent).filter(AuditEvent.action == "site.scan_deferred",
                                           AuditEvent.user_id == uid).count() == 1


def test_abandoned_scan_leaves_no_work_behind(monkeypatch):
    """Found while chasing an intermittent failure: when run() gave up, its other steps kept
    running in the pool and kept connecting (live lookups from a test). Now nothing outlives run()."""
    import threading
    import time

    lookups = []

    def no_dns(host, *a, **k):
        lookups.append(host)
        time.sleep(0.2)  # a slow lookup still in flight when the scan is abandoned
        raise socket.gaierror("no DNS in tests")

    monkeypatch.setattr(netguard.socket, "getaddrinfo", no_dns)
    monkeypatch.setattr(sitescan, "tls_probe", _spent)
    monkeypatch.setattr(sitescan, "doh", lambda name, rtype: [])
    before = threading.active_count()
    with pytest.raises(BudgetExceeded):
        sitescan.run("victim.test", deep=True)
    settled = len(lookups)
    time.sleep(0.5)
    assert len(lookups) == settled  # no step started a connection after run() returned
    assert settled <= 8  # at most one in-flight lookup per pool worker, never the whole scan
    assert threading.active_count() <= before + 8


def test_abandoned_scan_deadline_with_step_in_flight(monkeypatch, caplog):
    """A step still inside a connection when ABORT_WAIT expires: run() returns on the deadline,
    reports it, and the step is refused any further connection. No real traffic."""
    import threading
    import time

    inside, attempts = threading.Event(), []

    def slow_first_then_count(url, **k):
        if "security.txt" not in url:
            raise OSError("no network in tests")  # the scan's page fetches: not under test
        attempts.append(url)
        if len(attempts) == 1:
            inside.set()
            time.sleep(0.6)  # one in-flight connection that outlives the abort wait
        raise OSError("no network in tests")

    def stuck_sectxt(host, fetch):
        try:
            fetch(f"https://{host}/.well-known/security.txt")
        except OSError:
            pass
        return fetch(f"https://{host}/security.txt")  # second connection: must be refused

    def spent(host, *a, **k):
        inside.wait(2)
        raise BudgetExceeded("spent")

    monkeypatch.setattr(sitescan, "ABORT_WAIT", 0.1)
    monkeypatch.setattr(sitescan, "safe_request", slow_first_then_count)
    monkeypatch.setattr(sitescan, "security_txt_check", stuck_sectxt)
    monkeypatch.setattr(sitescan, "tls_probe", spent)
    monkeypatch.setattr(sitescan, "legacy_tls_accepted", lambda h: None)
    monkeypatch.setattr(sitescan, "doh", lambda name, rtype: [])
    monkeypatch.setattr(sitescan, "email_checks", lambda d, dns: [])
    monkeypatch.setattr(sitescan, "dns_checks", lambda d, dns: [])
    monkeypatch.setattr(sitescan, "exposure_checks", lambda h, fetch: [])
    monkeypatch.setattr(sitescan, "_pool", sitescan.ThreadPoolExecutor(max_workers=8))
    caplog.set_level("WARNING", logger=sitescan.__name__)
    started = time.monotonic()
    with pytest.raises(BudgetExceeded):
        sitescan.run("victim.test", deep=False)
    assert time.monotonic() - started < 0.5  # returned on the deadline, not after the slow step
    assert "in flight" in caplog.text
    time.sleep(0.8)  # let the slow step finish and try again
    assert len(attempts) == 1  # its second connection was refused by the stop flag


class _RedirectConn:
    """Fake pinned connection: every request answers 302 to another host. No sockets."""
    opened = []

    def __init__(self, host, ip, port, timeout):
        _RedirectConn.opened.append(host)
        self.on_response = None

    def request(self, *a, **k):
        pass

    def getresponse(self):
        if self.on_response:
            self.on_response()
        conn = self

        class R:
            status = 302
            def getheader(self, name):
                return f"https://hop{len(conn.opened)}.test/"
            def getheaders(self):
                return []
            def read(self, n):
                return b""
        return R()

    def close(self):
        pass


def test_redirect_after_cancellation_starts_no_connection(monkeypatch):
    """Per ChatGPT #46: the stop flag is checked before every redirect hop, not only on entry."""
    stop = threading.Event()
    _RedirectConn.opened = []
    monkeypatch.setattr(netguard, "resolve_public", lambda host, port, resolver=False: "93.184.215.14")
    monkeypatch.setattr(netguard, "_PinnedHTTPS", _RedirectConn)
    orig_init = _RedirectConn.__init__

    def init(self, *a):
        orig_init(self, *a)
        self.on_response = stop.set  # the scan is abandoned while the first hop is in flight
    monkeypatch.setattr(_RedirectConn, "__init__", init)
    with pytest.raises(netguard.BlockedRequest, match="cancelled"):
        netguard.safe_request("https://start.test/", max_redirects=5, cancelled=stop.is_set)
    assert _RedirectConn.opened == ["start.test"]  # the redirect target was never contacted


def test_scan_fetch_passes_its_stop_flag(monkeypatch):
    seen, fetched = {}, threading.Event()

    def spy(url, **k):
        seen.update(k)
        fetched.set()
        raise OSError("no network in tests")

    def spent_after_a_fetch(host, *a, **k):
        fetched.wait(2)  # deterministic: abandon only once a fetch has started
        raise BudgetExceeded("spent")

    monkeypatch.setattr(sitescan, "safe_request", spy)
    monkeypatch.setattr(sitescan, "tls_probe", spent_after_a_fetch)
    monkeypatch.setattr(sitescan, "doh", lambda name, rtype: [])
    with pytest.raises(BudgetExceeded):
        sitescan.run("victim.test", deep=False)
    assert callable(seen.get("cancelled")) and seen["cancelled"]() is True  # flag set on abandonment
