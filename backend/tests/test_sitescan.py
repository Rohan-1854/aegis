"""Site Scan: check logic (offline, fake network) and API rules."""
from datetime import datetime, timezone

import pytest

from app.modules.sitescan import routes as site_routes
from app.modules.sitescan import schema as site_schema
from app.modules.sitescan.hosts import normalize_host
from scanner import sitescan
from scanner.netguard import BlockedRequest, FetchResult, Hop, TLSInfo
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user
from tests.test_vault_family import person

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def res(headers=(), status=200, body=b"", final="https://example.org/"):
    return FetchResult(hops=[Hop(final, status)], final_url=final, status=status, body=body, headers=list(headers))


def by_id(checks):
    return {c.id: c for c in checks}


# ------------------------------------------------------------------ host validation
@pytest.mark.parametrize("raw,want", [
    ("Example.COM", "example.com"),
    ("https://www.example.com/login?x=1", "www.example.com"),
    ("example.com.", "example.com"),
    ("bücher.de", "xn--bcher-kva.de"),
])
def test_normalize_host_accepts(raw, want):
    assert normalize_host(raw) == want


@pytest.mark.parametrize("raw", ["localhost", "127.0.0.1", "10.0.0.1", "http://192.168.1.1/", "router.local",
                                 "intranet", "a..b.com", "http://user:pw@", "x" * 300 + ".com", "printer.lan", "-bad.com"])
def test_normalize_host_refuses(raw):
    with pytest.raises(ValueError):
        normalize_host(raw)


# ------------------------------------------------------------------ HTTPS
def test_https_checks():
    good = TLSInfo(ok=True, version="TLSv1.3", not_after="Jun  1 00:00:00 2027 GMT", issuer="Let's Encrypt")
    c = by_id(sitescan.https_checks("example.org", good, res(final="https://example.org/"), False, NOW))
    assert c["https"].status == "pass" and c["cert_expiry"].status == "pass" and c["http_redirect"].status == "pass"
    assert "legacy_tls" not in c

    soon = TLSInfo(ok=True, version="TLSv1.2", not_after="Dec 25 00:00:00 2026 GMT")
    c = by_id(sitescan.https_checks("example.org", soon, res(final="http://example.org/"), True, NOW))
    assert c["cert_expiry"].status == "fail" and "7 days" in c["cert_expiry"].title
    assert c["http_redirect"].status == "fail" and c["legacy_tls"].status == "warn"

    broken = TLSInfo(ok=False, error="certificate has expired", error_is_certificate=True)
    c = by_id(sitescan.https_checks("example.org", broken, None, None, NOW))
    assert c["https"].status == "fail" and "Renew" in c["https"].fix


# ------------------------------------------------------------------ headers
def test_header_checks_all_good():
    r = res([("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
             ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
             ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
             ("Set-Cookie", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")])
    c = by_id(sitescan.header_checks(r))
    assert all(ch.status == "pass" for ch in c.values()), {k: v.status for k, v in c.items()}


def test_header_checks_problems():
    r = res([("Strict-Transport-Security", "max-age=300"),
             ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'"),
             ("Server", "Apache/2.4.29 (Ubuntu)"), ("X-Powered-By", "PHP/7.2.1"),
             ("Set-Cookie", "PHPSESSID=x; path=/"), ("Set-Cookie", "ok=1; Secure; HttpOnly; SameSite=Strict")])
    c = by_id(sitescan.header_checks(r))
    assert c["hsts"].status == "warn" and c["csp"].status == "warn" and c["nosniff"].status == "warn"
    assert c["framing"].status == "warn" and c["referrer"].status == "warn"
    assert "PHP/7.2.1" in c["version_leak"].detail
    assert "PHPSESSID" in c["cookies"].detail and "ok (" not in c["cookies"].detail


def test_no_hsts_or_csp_fails():
    c = by_id(sitescan.header_checks(res()))
    assert c["hsts"].status == "fail" and c["csp"].status == "warn" and "cookies" not in c and "version_leak" not in c


# ------------------------------------------------------------------ email + DNS
def fake_dns(records):
    return lambda name, rtype: records.get((name, rtype), [])


def test_email_checks_good():
    dns = fake_dns({("example.org", "MX"): ["10 mx.example.org."],
                    ("example.org", "TXT"): ["v=spf1 include:_spf.google.com -all", "google-site-verification=x"],
                    ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.org"],
                    ("google._domainkey.example.org", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"]})
    c = by_id(sitescan.email_checks("example.org", dns))
    assert c["spf"].status == c["dmarc"].status == c["dkim"].status == "pass"


def test_email_checks_problems():
    dns = fake_dns({("example.org", "MX"): ["10 mx"], ("example.org", "TXT"): ["v=spf1 +all"],
                    ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=none"]})
    c = by_id(sitescan.email_checks("example.org", dns))
    assert c["spf"].status == "fail" and c["dmarc"].status == "warn" and c["dkim"].status == "info"

    c = by_id(sitescan.email_checks("example.org", fake_dns({("example.org", "TXT"): ["v=spf1 -all", "v=spf1 ~all"]})))
    assert c["spf"].status == "fail" and "More than one" in c["spf"].title
    assert c["dmarc"].status == "fail" and "dkim" not in c  # no MX: don't nag about DKIM

    c = by_id(sitescan.email_checks("example.org", fake_dns({})))
    assert "v=spf1 -all" in c["spf"].fix  # non-sending domain gets the lock-down record


def test_caa():
    assert sitescan.dns_checks("example.org", fake_dns({("example.org", "CAA"): ['0 issue "letsencrypt.org"']}))[0].status == "pass"
    assert sitescan.dns_checks("example.org", fake_dns({}))[0].status == "warn"


def test_doh_parses_and_joins_txt():
    body = b'{"Status":0,"Answer":[{"type":16,"data":"\\"v=spf1 include:a.com \\" \\"-all\\""},{"type":5,"data":"cname."}]}'
    out = sitescan.doh("example.org", "TXT", fetch=lambda url, **k: res(body=body))
    assert out == ["v=spf1 include:a.com -all"]


# ------------------------------------------------------------------ exposed files
def test_exposure_needs_real_content():
    pages = {
        "https://example.org/.git/HEAD": res(body=b"ref: refs/heads/main\n"),
        "https://example.org/.env": res(body=b"<html><body>Not found</body></html>"),  # soft-404 page
        "https://example.org/backup.sql": res(status=404, body=b"CREATE TABLE"),
    }

    def fetch(url, **k):
        if url in pages:
            return pages[url]
        raise BlockedRequest("refused")

    c = sitescan.exposure_checks("example.org", fetch=fetch)
    assert [ch.id for ch in c] == ["exposed:/.git/HEAD"]
    assert "ref: refs" not in c[0].detail  # contents are never echoed


def test_exposure_none_found():
    c = sitescan.exposure_checks("example.org", fetch=lambda url, **k: res(status=404))
    assert len(c) == 1 and c[0].status == "pass"


def test_env_probe_matches_real_env():
    env = next(p for p in sitescan.PROBES if p[0] == "/.env")[2]
    assert env(b"APP_KEY=base64:abc\nDB_PASSWORD=x\n") and not env(b"<!doctype html><html>APP=1")


# ------------------------------------------------------------------ score + verify
def test_score_and_grade():
    mk = lambda st, sev, id="x": sitescan.Check(id, "headers", st, sev, "t", "d")
    assert sitescan.score([mk("pass", "high"), mk("pass", "low")]) == (100, "A")
    assert sitescan.score([mk("pass", "high"), mk("warn", "high")]) == (75, "C")
    assert sitescan.score([mk("pass", "high"), mk("info", "high")]) == (100, "A")  # info doesn't count
    s, g = sitescan.score([mk("fail", "high", "https")] + [mk("pass", "high")] * 20)
    assert s == 40 and g == "F"  # broken HTTPS caps the grade


def test_verify_by_dns_or_file():
    tok = "A" * 32
    assert sitescan.verify("example.org", tok, fetch=lambda *a, **k: res(status=404),
                           dns_lookup=lambda n, t: [f"aegis-verify={tok}"] if n == "_aegis-verify.example.org" else []) == "dns"
    assert sitescan.verify("example.org", tok, fetch=lambda *a, **k: res(body=f"aegis-verify={tok}\n".encode()),
                           dns_lookup=lambda n, t: []) == "file"
    assert sitescan.verify("example.org", tok, fetch=lambda *a, **k: res(body=b"aegis-verify=other"),
                           dns_lookup=lambda n, t: []) is None


# ------------------------------------------------------------------ API
FAIL_IDS = ("dmarc", "hsts", "spf", "dkim")  # real ids, so fakes pass the strict result schema
SEVERITY = {"https": "high", "spf": "high", "dmarc": "high", "dkim": "medium", "hsts": "medium", "caa": "low",
            "security_txt": "low", "legacy_tls": "low", "exposed": "high"}


def _check(cid, st, title="ok", severity=None):
    return {"id": cid, "category": site_schema.CHECK_IDS.get(cid, "exposure"), "status": st,
            "severity": severity or SEVERITY.get(cid, "high"), "title": title, "detail": "", "fix": None}


def rescore(result):
    """Recompute score and grade the way the scanner does, after a test edits the checks."""
    checks = [site_schema.CheckResult.model_validate(c) for c in result["checks"]]
    score = site_schema.score_for(checks)
    return {**result, "score": score, "grade": site_schema.grade_for(score)}


def fake_result(host, deep, fails=("No DMARC policy",), warns=(), exposed=()):
    """A realistic, self-consistent scanner result (all required checks, score derived from checks)."""
    checks = {cid: _check(cid, "pass") for cid in ("https", "spf", "dmarc", "caa")}
    checks["security_txt"] = _check("security_txt", "info")
    if deep:
        checks["exposed"] = _check("exposed", "pass")
        for p in exposed:
            checks.pop("exposed", None)
            checks[f"exposed:{p}"] = _check(f"exposed:{p}", "fail", f"Exposed: {p}", "high")
    else:
        checks["legacy_tls"] = _check("legacy_tls", "info")
    for i, t in enumerate(fails):
        checks[FAIL_IDS[i]] = _check(FAIL_IDS[i], "fail", t)
    for w in warns:
        checks[w] = _check(w, "warn")
    return rescore({"host": host, "domain": host, "deep": deep, "coverage": "deep" if deep else "passive",
                    "score": 0, "grade": "F", "checks": list(checks.values()),
                    "categories": dict(site_schema.CATEGORIES), "scanned_at": NOW.isoformat()})


@pytest.fixture
def scanner(monkeypatch):
    calls = []

    def fake(path, body, timeout):
        calls.append((path, body))
        if path == "/site-verify":
            return {"method": "dns" if body["host"] == "verified.example.org" else None}
        return fake_result(body["host"], body["deep"])

    monkeypatch.setattr(site_routes, "_scanner", fake)
    return calls


def test_site_api_flow(client, scanner):
    person(client, "alice")
    assert client.post("/api/sites", json={"host": "http://127.0.0.1/"}, headers=ORIGIN).status_code == 422
    r = client.post("/api/sites", json={"host": "https://Verified.Example.org/x"}, headers=ORIGIN)
    assert r.status_code == 201
    site = r.json()
    assert site["host"] == "verified.example.org" and not site["verified"]
    assert site["verify"]["dns_name"] == "_aegis-verify.verified.example.org"
    assert client.post("/api/sites", json={"host": "verified.example.org"}, headers=ORIGIN).status_code == 409

    scan = client.post(f"/api/sites/{site['id']}/scan", headers=ORIGIN)
    assert scan.status_code == 200 and scanner[-1] == ("/site-scan", {"host": "verified.example.org", "deep": False})
    assert client.post(f"/api/sites/{site['id']}/scan", headers=ORIGIN).status_code == 429  # too soon

    v = client.post(f"/api/sites/{site['id']}/verify", headers=ORIGIN).json()
    assert v["verified"] and v["verify"] is None  # token no longer shown

    lst = client.get("/api/sites").json()
    assert lst[0]["last"]["grade"] == "C"
    expected = fake_result("verified.example.org", False)["score"]
    assert client.get(f"/api/sites/{site['id']}/report").json()["score"] == expected

    s = client.get("/api/score").json()
    part = next(p for p in s["parts"] if p["id"] == "site")
    assert part["points"] == round(expected * 40 / 100) and "No DMARC policy" in part["tip"]
    assert s["max"] == 100 and s["score"] == round(100 * (10 + part["points"]) / 140)


def test_unverified_site_stays_unverified(client, scanner):
    person(client, "alice")
    sid = client.post("/api/sites", json={"host": "example.org"}, headers=ORIGIN).json()["id"]
    r = client.post(f"/api/sites/{sid}/verify", headers=ORIGIN)
    assert r.status_code == 409 and "couldn't find" in r.json()["detail"]
    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
    assert scanner[-1][1]["deep"] is False  # no exposed-file probing without proof of ownership


def test_sites_are_private(client, scanner):
    _, a = person(client, "alice")
    sid = client.post("/api/sites", json={"host": "example.org"}, headers=ORIGIN).json()["id"]
    person(client, "bob")
    assert client.get("/api/sites").json() == []
    for call in (lambda: client.post(f"/api/sites/{sid}/scan", headers=ORIGIN),
                 lambda: client.post(f"/api/sites/{sid}/verify", headers=ORIGIN),
                 lambda: client.get(f"/api/sites/{sid}/report"),
                 lambda: client.delete(f"/api/sites/{sid}", headers=ORIGIN)):
        assert call().status_code == 404
    as_user(client, a)
    assert client.delete(f"/api/sites/{sid}", headers=ORIGIN).status_code == 204


def test_scanner_unavailable(client):
    person(client, "alice")
    sid = client.post("/api/sites", json={"host": "example.org"}, headers=ORIGIN).json()["id"]
    assert client.post(f"/api/sites/{sid}/scan", headers=ORIGIN).status_code == 503


# ------------------------------------------------------------------ passive mode makes no legacy-TLS handshake
def _offline_run(monkeypatch, deep):
    legacy_calls = []
    monkeypatch.setattr(sitescan, "tls_probe", lambda host: TLSInfo(ok=True, version="TLSv1.3", not_after="Jun  1 00:00:00 2027 GMT"))
    monkeypatch.setattr(sitescan, "legacy_tls_accepted", lambda host: legacy_calls.append(host) or True)
    monkeypatch.setattr(sitescan, "safe_request", lambda url, **k: res(final="https://example.org/"))
    monkeypatch.setattr(sitescan, "doh", lambda name, rtype: [])
    monkeypatch.setattr(sitescan, "security_txt_check", lambda host, **k: sitescan.Check("security_txt", "exposure", "info", "low", "x", "y"))
    monkeypatch.setattr(sitescan, "exposure_checks",  # real one always reports at least "exposed"
                        lambda host, **k: [sitescan.Check("exposed", "exposure", "pass", "high", "None exposed", "x")])
    return sitescan.run("example.org", deep, NOW), legacy_calls


def test_passive_scan_never_offers_legacy_tls(monkeypatch):
    out, calls = _offline_run(monkeypatch, deep=False)
    assert calls == []  # RFC 8996: a normal browser never offers only TLS 1.0/1.1
    c = {x["id"]: x for x in out["checks"]}
    assert c["legacy_tls"]["status"] == "info" and out["coverage"] == "passive"


def test_deep_scan_tests_legacy_tls(monkeypatch):
    out, calls = _offline_run(monkeypatch, deep=True)
    assert calls == ["example.org"] and out["coverage"] == "deep"
    assert {x["id"]: x for x in out["checks"]}["legacy_tls"]["status"] == "warn"


def test_skipped_legacy_check_has_no_score_impact():
    good = TLSInfo(ok=True, version="TLSv1.3", not_after="Jun  1 00:00:00 2027 GMT")
    passive = sitescan.https_checks("example.org", good, res(), None, NOW, deep=False)
    deep_clean = sitescan.https_checks("example.org", good, res(), False, NOW, deep=True)
    assert sitescan.score(passive) == sitescan.score(deep_clean)


# ------------------------------------------------------------------ fresh proof of ownership before every deep scan
def test_deep_scan_needs_fresh_proof(client, monkeypatch):
    from app.modules.alerts.models import Notification
    from app.core.db import SessionLocal

    owned = {"value": True}
    calls = []

    def fake(path, body, timeout):
        calls.append((path, body))
        if path == "/site-verify":
            return {"method": "dns" if owned["value"] else None}
        return fake_result(body["host"], body["deep"])

    monkeypatch.setattr(site_routes, "_scanner", fake)
    monkeypatch.setattr(site_routes, "MIN_INTERVAL", site_routes.timedelta(0))
    uid, _ = person(client, "alice")
    sid = client.post("/api/sites", json={"host": "owned.example.org"}, headers=ORIGIN).json()["id"]
    assert client.post(f"/api/sites/{sid}/verify", headers=ORIGIN).json()["verified"]

    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
    assert calls[-2][0] == "/site-verify" and calls[-1][1]["deep"] is True

    owned["value"] = False  # domain changed hands
    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
    assert calls[-1][1]["deep"] is False  # first failure already suppresses deep checks
    assert client.get("/api/sites").json()[0]["verified"] is True  # one blip doesn't un-verify

    owned["value"] = True  # success resets the count
    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
    assert calls[-1][1]["deep"] is True

    owned["value"] = False
    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
    site = client.get("/api/sites").json()[0]
    assert site["verified"] is False and site["verify"] is not None  # token shown again to re-verify
    with SessionLocal() as db:
        n = db.query(Notification).filter(Notification.user_id == uid, Notification.kind == "site.unverified").one()
        assert "owned.example.org" not in n.title + n.body  # generic text: host stays in-app


def test_regressions_compare_same_coverage(client, monkeypatch):
    """A passive scan after a deep one must not alert as a regression (or count as an improvement)."""
    from app.modules.alerts.models import Notification
    from app.core.db import SessionLocal

    owned = {"value": True}

    def fake(path, body, timeout):
        if path == "/site-verify":
            return {"method": "dns" if owned["value"] else None}
        if body["deep"]:
            return fake_result(body["host"], True, fails=())
        return fake_result(body["host"], False, fails=("No DMARC policy", "No HSTS"))

    monkeypatch.setattr(site_routes, "_scanner", fake)
    monkeypatch.setattr(site_routes, "MIN_INTERVAL", site_routes.timedelta(0))
    uid, _ = person(client, "alice")
    sid = client.post("/api/sites", json={"host": "owned.example.org"}, headers=ORIGIN).json()["id"]
    client.post(f"/api/sites/{sid}/verify", headers=ORIGIN)
    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)  # deep, grade A
    owned["value"] = False
    client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)  # passive, grade D: different coverage
    with SessionLocal() as db:
        kinds = [n.kind for n in db.query(Notification).filter(Notification.user_id == uid)]
    assert not any(k.startswith("site.grade_drop") or k == "site.new_problem" for k in kinds)


# ------------------------------------------------------------------ strict proof contract (review in chat.md #12)
@pytest.mark.parametrize("reply", [{"method": "yes"}, {"method": True}, {"method": 1}, {"method": ["dns"]},
                                   {"method": "dns", "extra": 1}, {}, {"method": "DNS"}])
def test_malformed_proof_never_authorises(client, monkeypatch, reply):
    calls = []

    def fake(path, body, timeout):
        calls.append((path, body))
        return reply if path == "/site-verify" else fake_result(body["host"], body["deep"])

    monkeypatch.setattr(site_routes, "_scanner", fake)
    person(client, "alice")
    sid = client.post("/api/sites", json={"host": "odd.example.org"}, headers=ORIGIN).json()["id"]
    r = client.post(f"/api/sites/{sid}/verify", headers=ORIGIN)
    assert r.status_code == 503 and client.get("/api/sites").json()[0]["verified"] is False


def _verified_site(client, monkeypatch, verify_reply):
    state = {"reply": {"method": "dns"}}
    calls = []

    def fake(path, body, timeout):
        calls.append((path, body))
        if path == "/site-verify":
            r = state["reply"]
            if isinstance(r, Exception):
                raise r
            return r
        return fake_result(body["host"], body["deep"])

    monkeypatch.setattr(site_routes, "_scanner", fake)
    monkeypatch.setattr(site_routes, "MIN_INTERVAL", site_routes.timedelta(0))
    person(client, "alice")
    sid = client.post("/api/sites", json={"host": "owned.example.org"}, headers=ORIGIN).json()["id"]
    assert client.post(f"/api/sites/{sid}/verify", headers=ORIGIN).json()["verified"]
    state["reply"] = verify_reply
    return sid, calls


@pytest.mark.parametrize("reply", [{"method": "maybe"}, {"bad": 1},
                                   site_routes.HTTPException(503, "down")])
def test_scanner_trouble_is_passive_but_keeps_verification(client, monkeypatch, reply):
    sid, calls = _verified_site(client, monkeypatch, reply)
    for _ in range(3):
        r = client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)
        assert r.status_code == 200, r.text  # say why, if this ever fails again
        assert calls[-1][0] == "/site-scan" and calls[-1][1]["deep"] is False  # fail closed for deep work
    assert client.get("/api/sites").json()[0]["verified"] is True  # our outage isn't proof of lost ownership


def test_result_must_match_requested_mode(client, monkeypatch):
    sid, calls = _verified_site(client, monkeypatch, {"method": "dns"})

    def lying(path, body, timeout):
        if path == "/site-verify":
            return {"method": None}
        return fake_result(body["host"], True)  # claims deep when passive was asked

    monkeypatch.setattr(site_routes, "_scanner", lying)
    assert client.post(f"/api/sites/{sid}/scan", headers=ORIGIN).status_code == 503


def test_failure_counter_is_atomic(client, monkeypatch):
    """Two callers holding stale copies of the site must both be counted."""
    from app.core.db import SessionLocal
    from app.core.tenant import bind_identity
    from app.modules.sitescan.models import Site

    sid, _ = _verified_site(client, monkeypatch, {"method": None})
    with SessionLocal() as seed:
        owner = seed.get(Site, sid).user_id
    with SessionLocal() as a, SessionLocal() as b:
        bind_identity(a, owner)
        bind_identity(b, owner)
        sa, sb = a.get(Site, sid), b.get(Site, sid)  # both read verify_failures == 0
        site_routes._still_owned(a, sa)
        site_routes._still_owned(b, sb)
    assert client.get("/api/sites").json()[0]["verified"] is False  # 2 failures counted, not 1


@pytest.mark.parametrize("check", [
    {"id": "exposed:/.env", "category": "exposure", "status": "fail", "severity": "high", "title": "Exposed: /.env", "detail": "x", "fix": None},
    {"id": "exposed", "category": "exposure", "status": "pass", "severity": "high", "title": "No files exposed", "detail": "x", "fix": None},
    {"id": "legacy_tls", "category": "https", "status": "warn", "severity": "low", "title": "Old TLS", "detail": "x", "fix": None},
    {"category": "https", "status": "pass"},
])
def test_passive_result_with_owner_only_findings_is_rejected(client, monkeypatch, check):
    def fake(path, body, timeout):
        assert body["deep"] is False
        base = fake_result(body["host"], False)
        others = [c for c in base["checks"] if c["id"] != check.get("id")]
        try:
            return rescore({**base, "checks": others + [check]})
        except ValueError:  # the malformed check can't be scored; send it as-is
            return {**base, "checks": others + [check]}

    monkeypatch.setattr(site_routes, "_scanner", fake)
    person(client, "alice")
    sid = client.post("/api/sites", json={"host": "example.org"}, headers=ORIGIN).json()["id"]
    assert client.post(f"/api/sites/{sid}/scan", headers=ORIGIN).status_code == 503
    assert client.get("/api/sites").json()[0]["last"] is None  # nothing stored
