"""Per-website budget in the API (Topic 3, layer A; chat.md #31-#34).

Charged before any outbound work, shared by every account and by the weekly rescan. Owned
fixtures only: a mock scanner transport, no live requests."""
import json

import httpx
from redis.exceptions import RedisError

from app.core.db import AuditEvent, SessionLocal
from app.modules.sitescan import routes as site_routes
from tests.conftest import ORIGIN
from tests.test_sitescan import fake_result
from tests.test_vault_family import person

HOST = "shared.example.org"


def _scanner(monkeypatch, scans=2, verifies=20):
    calls = []

    def handler(request):
        b = json.loads(request.content)
        if b["host"] == HOST:  # the weekly rescan also visits other tests' sites
            calls.append(request.url.path)
        if request.url.path == "/site-verify":
            return httpx.Response(200, json={"method": "dns"})
        return httpx.Response(200, json=fake_result(b["host"], b["deep"]))

    s = site_routes.get_settings()
    monkeypatch.setattr(site_routes, "_transport", httpx.MockTransport(handler))
    monkeypatch.setattr(s, "scanner_url", "http://scanner.test")
    monkeypatch.setattr(s, "site_host_scans_per_hour", scans)
    monkeypatch.setattr(s, "site_host_verifies_per_hour", verifies)
    monkeypatch.setattr(site_routes, "MIN_INTERVAL", site_routes.timedelta(0))
    return calls


def _add(client, name):
    person(client, name)
    r = client.post("/api/sites", json={"host": HOST}, headers=ORIGIN)
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def test_budget_is_shared_across_accounts(client, monkeypatch):
    calls = _scanner(monkeypatch, scans=2)
    a = _add(client, "alice")
    assert client.post(f"/api/sites/{a}/scan", headers=ORIGIN).status_code == 200
    assert client.post(f"/api/sites/{a}/scan", headers=ORIGIN).status_code == 200
    b = _add(client, "bob")
    before = len(calls)
    r = client.post(f"/api/sites/{b}/scan", headers=ORIGIN)
    assert r.status_code == 429
    assert r.json()["detail"] == site_routes.BUSY  # generic: doesn't say another account scans it
    assert len(calls) == before  # refused before any outbound work


def test_reserved_before_the_fresh_proof_check(client, monkeypatch):
    calls = _scanner(monkeypatch, scans=1)
    sid = _add(client, "alice")
    assert client.post(f"/api/sites/{sid}/verify", headers=ORIGIN).json()["verified"]
    assert client.post(f"/api/sites/{sid}/scan", headers=ORIGIN).status_code == 200
    before = len(calls)
    assert client.post(f"/api/sites/{sid}/scan", headers=ORIGIN).status_code == 429
    assert len(calls) == before  # no /site-verify either
    assert client.get("/api/sites").json()[0]["verified"] is True  # a refused scan is never proof loss


def test_verify_budget_is_shared_and_refused_before_the_scanner(client, monkeypatch):
    calls = _scanner(monkeypatch, verifies=1)

    def no_record(request):
        calls.append(request.url.path)
        return httpx.Response(200, json={"method": None})

    monkeypatch.setattr(site_routes, "_transport", httpx.MockTransport(no_record))
    a = _add(client, "alice")
    assert client.post(f"/api/sites/{a}/verify", headers=ORIGIN).status_code == 409  # no record yet
    b = _add(client, "bob")
    r = client.post(f"/api/sites/{b}/verify", headers=ORIGIN)
    assert r.status_code == 429 and r.json()["detail"] == site_routes.BUSY
    assert calls == ["/site-verify"]


def test_scheduled_rescan_over_budget_is_deferred(client, monkeypatch, worker_login):
    from app.modules.alerts import worker
    from app.modules.sitescan.models import SiteScan

    calls = _scanner(monkeypatch, scans=1)
    uid, _ = person(client, "alice")
    sid = client.post("/api/sites", json={"host": HOST}, headers=ORIGIN).json()["id"]
    assert client.post(f"/api/sites/{sid}/scan", headers=ORIGIN).status_code == 200
    before = len(calls)
    monkeypatch.setattr(worker, "RESCAN_EVERY", site_routes.timedelta(0))
    with SessionLocal(bind=worker_login) as db:  # only the worker login may record deferrals
        worker.rescan_sites(db)
    with SessionLocal() as db:
        assert db.query(SiteScan).filter(SiteScan.site_id == sid).count() == 1  # nothing new stored
        assert db.query(AuditEvent).filter(AuditEvent.action == "site.scan_deferred",
                                           AuditEvent.user_id == uid).count() == 1
    assert len(calls) == before


def test_limiter_outage_fails_closed(client, monkeypatch):
    calls = _scanner(monkeypatch)
    sid = _add(client, "alice")

    real = site_routes.limiter.retry_after

    def down(key, *a, **k):  # only the per-website budget is down; route limits still answer
        if key.startswith("scan_host:"):
            raise RedisError("down")
        return real(key, *a, **k)

    monkeypatch.setattr(site_routes.limiter, "retry_after", down)
    assert client.post(f"/api/sites/{sid}/scan", headers=ORIGIN).status_code == 503
    assert client.post(f"/api/sites/{sid}/verify", headers=ORIGIN).status_code == 503
    assert calls == []
