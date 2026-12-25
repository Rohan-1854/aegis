"""The scanner reads the internet, and Scam Check reads whatever a scammer wrote. Nothing in either may
crash them, hide a warning, or lead a request to an internal address."""
import random
import time
from types import SimpleNamespace

import ipaddress
import pytest
from fastapi.testclient import TestClient

from app.modules.scamcheck import routes as scam_routes
from app.modules.scamcheck.engine import MAX_LINKS, analyse
from app.modules.sitescan.hosts import normalize_host
from scanner import codeguard, intel, main, netguard, sitescan
from scanner.netguard import BlockedRequest, FetchResult, is_public_ip
from tests.conftest import ORIGIN

SCAM = "Your SBI account will be blocked today. Share your OTP now to complete KYC"


def ids(r):
    return {s.id for s in r.signals}


def reply(body, status=200):
    return lambda *a, **k: FetchResult(status=status, body=body)


# ------------------------------------------------------------------ Scam Check: tricks to get past it
def bold(s):
    return "".join(chr(0x1D5D4 + ord(c) - 65) if "A" <= c <= "Z" else chr(0x1D5EE + ord(c) - 97) if "a" <= c <= "z" else c for c in s)


def wide(s):
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in s)


@pytest.mark.parametrize("text", [
    SCAM, bold(SCAM), wide(SCAM), SCAM.replace(" ", "\u00a0"),
    *(SCAM.replace("O", "O" + c).replace("K", "K" + c).replace("b", "b" + c)
      for c in "\u200b\u200c\u200d\u2060\u00ad\ufeff\u202e\u2066\x00"),
    "\u200b".join(SCAM), "http://[ " + SCAM, "http://a\uff1ab/ " + SCAM,
], ids=lambda t: ascii(t)[:30])
def test_disguised_scam_is_still_a_scam(text):
    r = analyse(text)
    assert "txt_credentials" in ids(r)
    assert r.verdict == "likely_scam"


def test_hidden_characters_are_named():
    assert "txt_hidden_chars" in ids(analyse("Hello, ver\u200bify me"))


@pytest.mark.parametrize("text", ["नमस्ते, कल मिलते हैं", "क्\u200dष और र्\u200dय", "Family \U0001f468\u200d\U0001f469\u200d\U0001f467 dinner at 8", "\ufeffHello from Notepad"])
def test_ordinary_hindi_and_emoji_have_no_hidden_character_warning(text):
    assert not ids(analyse(text))


@pytest.mark.parametrize("n", [51, MAX_LINKS, MAX_LINKS + 40])
def test_a_bad_link_cannot_be_buried(n):
    r = analyse(" ".join(f"https://example{i}.com" for i in range(n - 1)) + " http://sbi-kyc-update.xyz/login")
    assert r.verdict != "no_red_flags" if n <= MAX_LINKS else "url_too_many" in ids(r)


@pytest.mark.parametrize("url", ["http://[", "http://[::1", "http://a\uff1ab/", "http://xn--11111111111111111111.com/",
                                 "https://" + "a" * 70 + ".com/", "http://a:99999/", "http://@/", "http://%00/"])
@pytest.mark.parametrize("source", ["paste", "qr"])
def test_unreadable_links_do_not_crash_the_check(client, url, source):
    r = client.post("/api/scamcheck", json={"content": f"see {url} now", "source": source, "online": False}, headers=ORIGIN)
    assert r.status_code == 200


def test_random_mixtures_never_crash():
    bits = ["http://", "https://", "[", "]", "@", "%", "%00", ".", "/", "?", "#", ":", "99999", "upi://pay?", "pa=", "&am=", "\x00", "\u202e",
            "\u200b", "xn--", "bit.ly/", "sbi", "\uff0e", "\uff1a", "From: ", "To: ", "Received:", "Return-Path: <", "\n", "\r\n",
            "Content-Type: multipart/mixed; boundary=\"x\"\n", "Subject: =?utf-8?b?", "?=", "a" * 70, "\U0001f642", "ह", "OTP", "1" * 20,
            "<a href=\"", "\">", "&#x", "mailto:", "[::1]", "--x", "ß", "İ", "ﬁ"]
    rng = random.Random(20261225)
    for _ in range(2500):
        text = "".join(rng.choice(bits) for _ in range(rng.randint(1, 14)))
        analyse(text, rng.choice(["paste", "qr"])).to_dict()


@pytest.mark.parametrize("body", [b"[]", b"null", b"x", b'{"domains":[]}', b'{"domains":{"a.com":5}}', b'{"short_links":["x"]}',
                                  b'{"short_links":[{"url":5}]}', b'{"safe_browsing":{"u":"x"}}', b'{"domains":{"a.com":{"age_days":"old"}}}'])
def test_a_broken_scanner_reply_falls_back_to_offline(monkeypatch, body):
    import httpx

    class Fake:
        def __init__(self, *a): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def post(self, *a, **k): return httpx.Response(200, content=body, request=httpx.Request("POST", "http://scanner/enrich"))

    monkeypatch.setattr(scam_routes, "scanner_client", Fake)
    monkeypatch.setattr(scam_routes.settings, "scanner_url", "http://scanner")
    data, status = scam_routes.run_online_checks({"domains": ["a.com"]})
    assert data is None and status == {"checked": False, "reason": "unavailable"}


# ------------------------------------------------------------------ outbound addresses
@pytest.mark.parametrize("ip", """0.0.0.0 0.1.2.3 10.0.0.1 100.64.0.1 100.100.100.200 127.0.0.1 127.1.2.3 168.63.129.16 169.254.169.254
    172.16.0.1 192.0.0.192 192.0.2.1 192.88.99.1 192.168.1.1 198.18.0.1 198.51.100.1 203.0.113.1 224.0.0.1 240.0.0.1 255.255.255.255
    :: ::1 ::127.0.0.1 ::ffff:10.0.0.1 ::ffff:127.0.0.1 64:ff9b::7f00:1 64:ff9b:1::1 100::1 2001::1 2001:db8::1 2002:7f00:1:: 3fff::1
    5f00::1 fc00::1 fd00:ec2::254 fe80::1 fec0::1 ff02::1""".split())
def test_internal_and_special_addresses_are_refused(ip):
    assert not is_public_ip(ipaddress.ip_address(ip))


@pytest.mark.parametrize("url", ["http://[", "//[::1", "http://a:99999/", "http://a:-1/", "https://" + "a" * 70 + ".com/", "http://a..b/",
                                 "http:///x", "", "javascript:alert(1)", "http://u@example.com/", "http://example.com:8080/", "http://a\uff1ab/"])
def test_unusable_addresses_are_refused_not_crashed_on(url):
    with pytest.raises(BlockedRequest):
        netguard.validate_url(url)


@pytest.mark.parametrize("location", ["http://[bad", "//[::1", "https://bit.ly:99999/", "https://" + "a" * 70 + ".bit.ly/", "http://[::1]/",
                                      "javascript:alert(1)", "file:///etc/passwd", "\x00", "http://127.0.0.1/"])
def test_a_short_link_leading_anywhere_never_crashes_or_connects(monkeypatch, location):
    asked = []

    class Conn:
        sock = None
        def __init__(self, host, ip, port, timeout): asked.append((host, ip))
        def request(self, *a, **k): pass
        def close(self): pass
        def getresponse(self):
            return SimpleNamespace(status=301, getheader=lambda n: location, getheaders=lambda: [])

    monkeypatch.setattr(netguard, "_PinnedHTTPS", Conn)
    monkeypatch.setattr(netguard, "_PinnedHTTP", Conn)
    monkeypatch.setattr(netguard, "resolve_public", lambda host, port, resolver=False: "93.184.215.14")
    intel.expand_short_link("https://bit.ly/x")
    assert {h for h, _ in asked} == {"bit.ly"}


@pytest.mark.parametrize("url", ["http://[bad", "bit.ly:99999/x", "https://bit.ly/a b\r\nX: y", "https://" + "a" * 70 + ".bit.ly/x"])
def test_a_broken_short_link_is_an_error_not_a_crash(url):
    out = intel.expand_short_link(url)
    assert out["error"] and out["destination"] is None


# ------------------------------------------------------------------ replies from outside services
@pytest.mark.parametrize("n,body", enumerate([
    b"[]", b"null", b"5", b"x", b"", b'{"events":["x"]}', b'{"events":5}', b'{"entities":["x"]}',
    b'{"entities":[{"roles":["registrar"],"vcardArray":[null,[["fn"]]]}]}', b'{"events":[{"eventAction":"registration","eventDate":5}]}',
    b'{"events":[{"eventAction":"registration","eventDate":"2020-01-01"}]}', b"[" * 100_000]))
def test_odd_registry_replies(n, body):
    out = intel.domain_age(f"odd-{n}.example", fetch=reply(body))
    assert out["error"] and out["age_days"] is None


@pytest.mark.parametrize("body", [b"[]", b"x", b'{"matches":[{}]}', b'{"matches":5}', b"[" * 100_000])
def test_odd_safe_browsing_replies(body):
    with pytest.raises(BlockedRequest):
        intel.safe_browsing(["http://a.example"], "k", fetch=reply(body))


@pytest.mark.parametrize("body", [b"[]", b"5", b'{"Answer":5}', b'{"Answer":{"a":1}}'])
def test_odd_dns_replies(body):
    with pytest.raises(BlockedRequest):
        sitescan.doh("a.example", "TXT", fetch=reply(body))


def test_odd_dns_answers_are_skipped():
    assert sitescan.doh("a.example", "TXT", fetch=reply(b'{"Answer":["x",null,{"type":16,"data":"\\"ok\\""}]}')) == ["ok"]


@pytest.fixture
def worker(monkeypatch):
    monkeypatch.setattr(main, "TOKEN", "t")
    monkeypatch.setattr(main, "GSB_KEY", "k")
    monkeypatch.setattr(main, "ANSWER_WITHIN", 0.6)
    monkeypatch.setattr(intel, "domain_age", lambda d: {"created": "2026-12-20", "age_days": 5, "registrar": None, "error": None})
    monkeypatch.setattr(intel, "expand_short_link", lambda u: {"url": u, "chain": [], "destination": "https://bad.example.com/x", "error": None})
    monkeypatch.setattr(intel, "safe_browsing", lambda urls, key: {u: ["MALWARE"] for u in urls if "bad" in u})
    c = TestClient(main.app, headers={"X-Scanner-Token": "t"})
    return lambda **body: c.post("/enrich", json=body)


def test_enrich_answers_everything(worker):
    r = worker(domains=["new.example.com"], short_links=["https://bit.ly/a"], urls=["http://bad.example.org/"]).json()
    assert r["domains"]["new.example.com"]["age_days"] == 5
    assert r["domains"]["example.com"]["age_days"] == 5  # where the short link leads
    assert set(r["safe_browsing"]) == {"http://bad.example.org/", "https://bad.example.com/x"}


@pytest.mark.parametrize("slow", ["domain_age", "expand_short_link", "safe_browsing"])
@pytest.mark.parametrize("how", ["slow", "crash"])
def test_one_bad_lookup_never_costs_the_other_answers(worker, monkeypatch, slow, how):
    def bad(*a, **k):
        if how == "crash":
            raise RuntimeError("surprise")
        time.sleep(1.5)

    monkeypatch.setattr(intel, slow, bad)
    t = time.monotonic()
    r = worker(domains=["new.example.com"], short_links=["https://bit.ly/a"], urls=["http://bad.example.org/"])
    assert r.status_code == 200 and time.monotonic() - t < 1.4
    out = r.json()
    if slow != "domain_age":
        assert out["domains"]["new.example.com"]["age_days"] == 5
    if slow != "expand_short_link":
        assert out["short_links"][0]["destination"]
    if slow != "safe_browsing":
        assert "http://bad.example.org/" in out["safe_browsing"]
    else:
        assert out["safe_browsing"] is None  # not checked, which must not read as "nothing found"


@pytest.mark.parametrize("path", ["/enrich", "/site-scan", "/site-verify", "/codeguard-verify", "/codeguard-scan", "/pwned-range"])
def test_an_odd_service_password_is_refused_not_crashed_on(monkeypatch, path):
    monkeypatch.setattr(main, "TOKEN", "t")
    bodies = {"/enrich": {}, "/site-scan": {"host": "a.example"}, "/site-verify": {"host": "a.example", "token": "x" * 24},
              "/codeguard-verify": {"repo": "a/b", "challenge_digest": "0" * 64}, "/pwned-range": {"prefix": "ABCDE"},
              "/codeguard-scan": {"repo": "a/b", "challenge_digest": "0" * 64, "repo_id": 1, "owner_id": 1}}
    c = TestClient(main.app, raise_server_exceptions=False)
    for token in (None, "", "x", "é".encode("latin-1"), b"t\xff"):
        r = c.post(path, json=bodies[path], headers={} if token is None else {"X-Scanner-Token": token})
        assert r.status_code == 401


# ------------------------------------------------------------------ Site Scan rules
def spf(record):
    def dns(name, rtype):
        return [record] if rtype == "TXT" and not name.startswith("_") else []
    return next(c.status for c in sitescan.email_checks("a.example", dns) if c.id == "spf")


@pytest.mark.parametrize("record,status", [
    ("v=spf1 -all", "pass"), ("v=spf1 include:x.example ~all", "pass"), ("v=spf1 redirect=_spf.google.com", "pass"), ("V=SPF1 -ALL", "pass"),
    ("v=spf1 +all", "fail"), ("v=spf1 all", "fail"), ("v=spf1 ?all", "fail"),
    ("v=spf1 include:my-all.example", "warn"), ("v=spf1 a mx", "warn"),
])
def test_spf_ending(record, status):
    assert spf(record) == status


def headers(*pairs):
    return {c.id: c for c in sitescan.header_checks(FetchResult(status=200, headers=list(pairs)))}


@pytest.mark.parametrize("cookie,status", [
    ("a=b; Secure; HttpOnly; SameSite=Lax", "pass"), ("a=b;secure;httponly;samesite=lax", "pass"), ("a=b", "warn"),
    ("a=secure; HttpOnly; SameSite=Lax", "warn"), ("a=samesite=x; Secure; HttpOnly", "warn"),
])
def test_cookie_flags(cookie, status):
    assert headers(("Set-Cookie", cookie))["cookies"].status == status


@pytest.mark.parametrize("csp,status", [
    ("default-src 'self'", "pass"), ("script-src 'self' 'unsafe-inline'", "warn"), ("default-src 'self' 'unsafe-inline'", "warn"),
    ("default-src 'unsafe-inline'; script-src 'self'", "pass"), ("script-src 'self'; style-src 'unsafe-inline'", "pass"),
    ("script-src 'unsafe-inline' 'nonce-abc'", "pass"),
])
def test_csp_inline_scripts(csp, status):
    assert headers(("Content-Security-Policy", csp))["csp"].status == status


def test_huge_hsts_value_does_not_crash():
    assert headers(("Strict-Transport-Security", "max-age=" + "9" * 400))["hsts"].status == "pass"


@pytest.mark.parametrize("raw", ["", " ", "a", "localhost", "127.0.0.1", "[::1]", "http://[", "a..b", "a.local", "a.internal", "x" * 64 + ".com",
                                 "a.com\nb.com", "http://a_b.com", "a b.com", "\u202ea.com", "1.2.3", "com", ".com", "-a.com"])
def test_addresses_site_scan_refuses(raw):
    with pytest.raises(ValueError):
        normalize_host(raw)


# ------------------------------------------------------------------ Code Guard: secrets in very long lines
KEY_FILE = '{"type":"service_account","private_key_id":"' + "a" * 40 + '","private_key":"-----BEGIN ' + 'PRIVATE KEY-----\\n' + "A" * 1700 + '"}'


@pytest.mark.parametrize("before", [0, 1390, 1395, 1990, 1999, 2000, 5000])
def test_a_secret_in_a_long_line_is_found(before):
    line = "x" * before + " " + "AKIA" + "ABCDEFGHIJKLMNOP" + " " + "y" * 3000
    assert [(k, ln) for k, _, ln in codeguard.secret_hits("app.json", line)] in ([("AWS access key", 1)], [("AWS access key", 1)] * 2)


def test_a_key_file_saved_as_one_line_is_reported_once():
    scan = codeguard.SecretScan()
    scan.add("service.json", KEY_FILE.encode())
    assert [c.id for c in scan.checks()] == ["secret:service.json:1"]
    assert "AAAA" not in scan.checks()[0].detail


@pytest.mark.parametrize("line", ["xoxb-" + "1a" * 5, 'pwd_secret="Xk3!vB8#qLz9"', "redis://a:123456@h"])
def test_the_shortest_secrets_are_not_skipped(line):
    assert codeguard.secret_hits("a.py", line)


def test_long_lines_stay_quick():
    t = time.perf_counter()
    codeguard.secret_hits("big.js", "a1:" * (codeguard.MAX_FILE // 3))
    assert time.perf_counter() - t < 5
