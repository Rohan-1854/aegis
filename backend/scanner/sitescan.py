"""Site Scan: a security report card for a website. Runs only inside the scanner worker.

Passive checks (any domain): the same requests any visitor's browser makes, plus public DNS.
Deep checks (verified domains only): a handful of requests for files that should never be
public. File contents are never returned, only "exposed: yes/no".

Every network call goes through netguard (public IPs only, pinned, size and time limits).
DNS is resolved via DNS-over-HTTPS so no resolver library is needed.
"""
from __future__ import annotations

import json
import re
import ssl
import logging
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import quote

from app.modules.sitescan.hosts import normalize_host  # pure function, shared with the API
from scanner import intel
from scanner.netguard import BlockedRequest, BudgetExceeded, FetchResult, TLSInfo, legacy_tls_accepted, safe_request, tls_probe

WEIGHT = {"high": 10, "medium": 5, "low": 2}
CATEGORIES = {
    "https": "Secure connection (HTTPS)",
    "headers": "Browser protections",
    "email": "Email spoofing protection",
    "dns": "Domain settings",
    "exposure": "Exposed files",
}


@dataclass
class Check:
    id: str
    category: str
    status: str  # pass | warn | fail | info
    severity: str  # high | medium | low
    title: str
    detail: str
    fix: str | None = None


# ------------------------------------------------------------------ DNS over HTTPS
def txt_strings(v: str) -> str:
    """Join the quoted strings of a TXT record ('"a" "b"' -> 'ab'), keeping escapes as written.

    One linear pass. It replaces re.findall(r'"((?:[^"\\]|\\.)*)"', v), which is quadratic when
    a quote is never closed: 9.4 s on a 32 KB value (found by tests/test_redos.py). Same output as
    that regex on every newline-free string up to 8 characters over the characters that matter
    (tests/test_redos.py::test_txt_strings_matches_old_regex); DNS presentation format has no raw newlines.
    """
    out: list[str] = []
    cur: list[str] = []
    inside, i, n = False, 0, len(v)
    while i < n:
        ch = v[i]
        if not inside:
            if ch == '"':
                inside, cur = True, []
        elif ch == "\\" and i + 1 < n:
            cur.append(v[i:i + 2])
            i += 1
        elif ch == '"':
            out.append("".join(cur))
            inside = False
        else:
            cur.append(ch)
        i += 1
    return "".join(out)


def doh(name: str, rtype: str, fetch=safe_request) -> list[str]:
    r = fetch(f"https://cloudflare-dns.com/dns-query?name={quote(name)}&type={rtype}",
              headers={"Accept": "application/dns-json"}, max_redirects=0, max_body=64_000, resolver=True)
    if r.status != 200:
        raise BlockedRequest(f"dns http_{r.status}")
    data = json.loads(r.body or b"{}")
    if not isinstance(data, dict) or not isinstance(data.get("Answer") or [], list):
        raise BlockedRequest("dns: unexpected response")
    want = {"TXT": 16, "MX": 15, "CAA": 257, "A": 1, "AAAA": 28}[rtype]
    out = []
    for a in data.get("Answer", []) or []:
        if isinstance(a, dict) and a.get("type") == want:
            v = str(a.get("data", ""))
            if rtype == "TXT":  # "part1" "part2" -> part1part2
                v = txt_strings(v) or v.strip('"')
            out.append(v)
    return out


# ------------------------------------------------------------------ HTTPS
def _days_left(not_after: str | None, now: datetime) -> int | None:
    if not not_after:
        return None
    try:
        exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
    except ValueError:
        return None
    return (exp - now).days


def https_checks(host: str, tls: TLSInfo, http_res: FetchResult | None, legacy: bool | None, now: datetime,
                 deep: bool = True) -> list[Check]:
    c: list[Check] = []
    if not tls.ok:
        no_service = (tls.error or "").startswith("no HTTPS")
        c.append(Check("https", "https", "fail", "high", "HTTPS isn't working",
                       f"Visitors can't connect securely: {tls.error}.",
                       "Turn on HTTPS with a free certificate (e.g. Let's Encrypt, or your host's/Cloudflare's SSL setting)."
                       if no_service else "Renew or fix the certificate so it matches this domain and comes from a trusted authority."))
    else:
        c.append(Check("https", "https", "pass", "high", "HTTPS works",
                       f"Valid certificate from {(tls.issuer or 'a trusted authority')[:100]}" + (f" ({tls.version})." if tls.version else ".")))
        days = _days_left(tls.not_after, now)
        if days is not None:
            if days < 14:
                c.append(Check("cert_expiry", "https", "fail", "high", f"Certificate expires in {days} days",
                               "When it expires, browsers will show a full-page warning to every visitor.",
                               "Renew it now, and turn on auto-renewal."))
            elif days < 30:
                c.append(Check("cert_expiry", "https", "warn", "medium", f"Certificate expires in {days} days",
                               "It should renew automatically; worth checking that it does.", "Confirm auto-renewal is on."))
            else:
                c.append(Check("cert_expiry", "https", "pass", "medium", "Certificate isn't close to expiring", f"{days} days left."))
        if tls.version in ("TLSv1", "TLSv1.1"):
            c.append(Check("tls_version", "https", "fail", "medium", f"Old encryption ({tls.version})",
                           "Your server prefers an outdated TLS version.", "Enable TLS 1.2 and 1.3 in your server or host settings."))
        if not deep:
            # Offering only TLS 1.0/1.1 is not something a normal browser does (RFC 8996),
            # so this test runs only for verified owners. Info: no score impact.
            c.append(Check("legacy_tls", "https", "info", "low", "Old TLS 1.0/1.1: not tested",
                           "This test makes a connection a normal browser wouldn't, so it only runs for verified owners.",
                           "Verify that you own this site to include it."))
        elif legacy:
            c.append(Check("legacy_tls", "https", "warn", "low", "Old TLS 1.0/1.1 still allowed",
                           "Modern browsers don't need these and they have known weaknesses.", "Disable TLS 1.0 and 1.1."))

    if http_res is not None:
        final = http_res.final_url or ""
        if final.startswith(f"https://"):
            c.append(Check("http_redirect", "https", "pass", "medium", "http:// sends visitors to https://", "Plain-HTTP visits are upgraded."))
        else:
            c.append(Check("http_redirect", "https", "fail" if tls.ok else "info", "medium", "http:// doesn't redirect to https://",
                           "Anyone who types the address without https:// gets an unprotected page.",
                           "Add a permanent (301) redirect from http:// to https://."))
    return c


# ------------------------------------------------------------------ headers + cookies
def _script_rule(csp: str) -> str:
    """The part of a CSP that governs scripts: script-src, or default-src when there is none."""
    rules: dict[str, str] = {}
    for part in csp.split(";"):
        name, _, value = part.strip().partition(" ")
        rules.setdefault(name.lower(), value.lower())  # browsers use the first of a repeated rule
    return rules.get("script-src", rules.get("default-src", ""))


def header_checks(res: FetchResult) -> list[Check]:
    c: list[Check] = []
    h = res.header

    hsts = h("strict-transport-security") or ""
    m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
    age = int(m.group(1)) if m else 0
    if age >= 15_552_000:
        c.append(Check("hsts", "headers", "pass", "medium", "Browsers are told to always use HTTPS (HSTS)", hsts))
    elif hsts:
        c.append(Check("hsts", "headers", "warn", "medium", "HSTS is set, but for a short time", f"max-age is {age // 86400} days.",
                       "Use: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
    else:
        c.append(Check("hsts", "headers", "fail", "medium", "No HSTS header",
                       "Without it, a first visit over public Wi-Fi can be downgraded to plain HTTP.",
                       "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"))

    csp = h("content-security-policy") or ""
    if not csp:
        c.append(Check("csp", "headers", "warn", "medium", "No Content-Security-Policy",
                       "A CSP limits the damage if an attacker manages to inject a script into your pages.",
                       "Start with: Content-Security-Policy: default-src 'self'; frame-ancestors 'self'; object-src 'none'"))
    elif "'unsafe-inline'" in _script_rule(csp) and "'nonce-" not in csp and "'strict-dynamic'" not in csp:
        c.append(Check("csp", "headers", "warn", "low", "CSP allows inline scripts",
                       "'unsafe-inline' in script-src removes most of the protection.", "Move to nonce- or hash-based scripts."))
    else:
        c.append(Check("csp", "headers", "pass", "medium", "Content-Security-Policy is set", csp[:160] + ("…" if len(csp) > 160 else "")))

    if (h("x-content-type-options") or "").lower().strip() == "nosniff":
        c.append(Check("nosniff", "headers", "pass", "low", "MIME sniffing is off", "X-Content-Type-Options: nosniff"))
    else:
        c.append(Check("nosniff", "headers", "warn", "low", "MIME sniffing isn't disabled",
                       "Browsers may guess file types, which attackers can abuse.", "Add: X-Content-Type-Options: nosniff"))

    xfo = (h("x-frame-options") or "").lower()
    if xfo in ("deny", "sameorigin") or "frame-ancestors" in csp:
        c.append(Check("framing", "headers", "pass", "medium", "Protected against clickjacking", "Other sites can't hide your pages in a frame."))
    else:
        c.append(Check("framing", "headers", "warn", "medium", "Pages can be framed by other sites",
                       "Attackers can overlay your site to trick visitors into clicking (clickjacking).",
                       "Add: X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors 'self')"))

    if h("referrer-policy"):
        c.append(Check("referrer", "headers", "pass", "low", "Referrer-Policy is set", h("referrer-policy") or ""))
    else:
        c.append(Check("referrer", "headers", "warn", "low", "No Referrer-Policy",
                       "Full page addresses (which can include private details) may leak to other sites.",
                       "Add: Referrer-Policy: strict-origin-when-cross-origin"))

    leaks = [f"{k}: {(h(k) or '')[:100]}" for k in ("server", "x-powered-by", "x-aspnet-version") if h(k) and re.search(r"\d", h(k) or "")]
    if leaks:
        c.append(Check("version_leak", "headers", "warn", "low", "Server software versions are public",
                       "; ".join(leaks) + ". This tells attackers exactly which known bugs to try.",
                       "Hide version numbers (e.g. server_tokens off; expose_php = Off)."))

    cookies = res.header_all("set-cookie")
    weak = []
    for ck in cookies:
        name = ck.split("=", 1)[0].strip()
        flags = {part.partition("=")[0].strip().lower() for part in ck.split(";")[1:]}  # the space is optional
        missing = [flag for flag in ("Secure", "HttpOnly", "SameSite") if flag.lower() not in flags]
        if missing:
            weak.append(f"{name} (no {', '.join(missing)})")
    if cookies:
        if weak:
            c.append(Check("cookies", "headers", "warn", "medium", "Some cookies lack safety flags", "; ".join(weak[:5]),
                           "Set Secure, HttpOnly and SameSite=Lax (or Strict) on cookies, especially login cookies."))
        else:
            c.append(Check("cookies", "headers", "pass", "medium", "Cookies have safety flags", f"{len(cookies)} cookie(s) checked."))
    return c


# ------------------------------------------------------------------ email + DNS
DKIM_SELECTORS = ("google", "selector1", "selector2", "default", "k1", "dkim", "mail", "s1", "s2", "zoho")


def email_checks(domain: str, dns: Callable[[str, str], list[str]]) -> list[Check]:
    c: list[Check] = []
    mx = dns(domain, "MX")
    spf = [t for t in dns(domain, "TXT") if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dns(f"_dmarc.{domain}", "TXT") if t.lower().startswith("v=dmarc1")]
    sends_mail = bool(mx)

    if len(spf) > 1:
        c.append(Check("spf", "email", "fail", "high", "More than one SPF record",
                       "Receivers treat this as an error, so SPF effectively doesn't work.", "Merge them into one v=spf1 record."))
    elif not spf:
        c.append(Check("spf", "email", "fail", "high", "No SPF record",
                       "Anyone can send email that claims to be from @" + domain + ".",
                       f'Add a TXT record on {domain}: v=spf1 include:<your email provider> -all' if sends_mail
                       else f"This domain doesn't send email: add TXT on {domain}: v=spf1 -all"))
    else:
        rec = spf[0]
        # Whole terms only: "include:my-all.example" is not "-all". A bare "all" means "+all" (RFC 7208, 4.6.2).
        terms = rec.lower().split()[1:]
        if {"all", "+all", "?all"} & set(terms):
            c.append(Check("spf", "email", "fail", "high", "SPF allows anyone", rec, "End the record with -all (or ~all)."))
        elif {"-all", "~all"} & set(terms) or any(t.startswith("redirect=") for t in terms):
            c.append(Check("spf", "email", "pass", "high", "SPF is set", rec))
        else:
            c.append(Check("spf", "email", "warn", "high", "SPF has no ending rule", rec, "End the record with -all (or ~all)."))

    if not dmarc:
        c.append(Check("dmarc", "email", "fail", "high", "No DMARC policy",
                       "Without DMARC, inboxes don't know to reject fake email in your name. This is how most phishing "
                       "in a company's name gets delivered.",
                       f"Add TXT on _dmarc.{domain}: v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"))
    else:
        pol = (re.search(r"\bp\s*=\s*(\w+)", dmarc[0], re.I) or [None, "none"])[1].lower()
        if pol in ("reject", "quarantine"):
            c.append(Check("dmarc", "email", "pass", "high", f"DMARC policy: {pol}", dmarc[0]))
        else:
            c.append(Check("dmarc", "email", "warn", "high", "DMARC is only monitoring (p=none)",
                           "Fake email in your name is still delivered; you just get reports about it.",
                           "Once reports look clean, change to p=quarantine, then p=reject."))

    if sends_mail:
        found = [s for s in DKIM_SELECTORS if any("p=" in t for t in dns(f"{s}._domainkey.{domain}", "TXT"))]
        if found:
            c.append(Check("dkim", "email", "pass", "medium", "DKIM signing found", f"Selector(s): {', '.join(found)}."))
        else:
            c.append(Check("dkim", "email", "info", "medium", "DKIM not found under common names",
                           "DKIM may still be set up under a custom selector; we can only check common ones.",
                           "Make sure your email provider's DKIM signing is turned on."))
    return c


def dns_checks(domain: str, dns: Callable[[str, str], list[str]]) -> list[Check]:
    caa = dns(domain, "CAA")
    if caa:
        return [Check("caa", "dns", "pass", "low", "Certificate issuers are restricted (CAA)", "; ".join(v[:200] for v in caa[:3]))]
    return [Check("caa", "dns", "warn", "low", "No CAA record",
                  "Any certificate authority may issue certificates for your domain.",
                  f'Add CAA on {domain}: 0 issue "letsencrypt.org" (use your actual certificate provider)')]


# ------------------------------------------------------------------ exposed files (verified owners only)
PROBES: list[tuple[str, str, Callable[[bytes], bool]]] = [
    ("/.git/HEAD", "Git repository (source code and history)", lambda b: b.startswith(b"ref: refs/") or bool(re.fullmatch(rb"[0-9a-f]{40}\s*", b))),
    ("/.env", "Environment file (often passwords and API keys)",
     lambda b: b"<html" not in b[:500].lower() and bool(re.search(rb"(?m)^[A-Z][A-Z0-9_]{2,}=", b))),
    ("/.DS_Store", "macOS folder index (lists your files)", lambda b: b[:8] == b"\x00\x00\x00\x01Bud1"),
    ("/wp-config.php.bak", "WordPress config backup (database password)", lambda b: b"DB_PASSWORD" in b),
    ("/backup.sql", "Database dump", lambda b: b"CREATE TABLE" in b or b"INSERT INTO" in b),
    ("/server-status", "Apache status page (live visitor details)", lambda b: b"Apache Server Status" in b),
    ("/phpinfo.php", "PHP info page (server configuration)", lambda b: b"PHP Version" in b and b"phpinfo" in b.lower()),
]


def exposure_checks(host: str, fetch=safe_request) -> list[Check]:
    c: list[Check] = []
    for path, what, looks_real in PROBES:
        try:
            r = fetch(f"https://{host}{path}", max_redirects=0, max_body=32_768, timeout=5.0)
        except BudgetExceeded:
            raise  # never read a spent budget as "nothing there"
        except BlockedRequest:
            continue
        if r.status == 200 and looks_real(r.body or b""):
            c.append(Check(f"exposed:{path}", "exposure", "fail", "high", f"Exposed: {path}",
                           f"{what} can be downloaded by anyone. We didn't keep its contents.",
                           f"Block {path} on your web server (or delete it), then change any passwords or keys it contained."))
    if not c:
        c.append(Check("exposed", "exposure", "pass", "high", "No common sensitive files exposed",
                       f"Checked {len(PROBES)} well-known paths (git, .env, backups, status pages)."))
    return c


def security_txt_check(host: str, fetch=safe_request) -> Check:
    try:
        r = fetch(f"https://{host}/.well-known/security.txt", max_redirects=2, max_body=32_768)
        ok = r.status == 200 and b"contact:" in (r.body or b"").lower()
    except BudgetExceeded:
        raise  # never read a spent budget as "nothing there"
    except BlockedRequest:
        ok = False
    if ok:
        return Check("security_txt", "exposure", "pass", "low", "security.txt published", "Researchers know how to report problems to you.")
    return Check("security_txt", "exposure", "info", "low", "No security.txt",
                 "A security.txt tells people who find a problem how to report it to you.",
                 "Publish /.well-known/security.txt with a Contact: line (see securitytxt.org).")


# ------------------------------------------------------------------ score + run
def score(checks: list[Check]) -> tuple[int, str]:
    possible = earned = 0
    for ch in checks:
        if ch.status == "info":
            continue
        w = WEIGHT[ch.severity]
        possible += w
        earned += w if ch.status == "pass" else w // 2 if ch.status == "warn" else 0
    s = round(100 * earned / possible) if possible else 0
    if any(ch.status == "fail" and ch.id == "https" for ch in checks):
        s = min(s, 40)  # no working HTTPS caps the grade
    grade = "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 65 else "D" if s >= 50 else "F"
    return s, grade


_pool = ThreadPoolExecutor(max_workers=8)
# How long an abandoned scan waits for its in-flight steps. Python cannot cancel a running thread, so a
# step still inside one connection when this expires is left to its own socket timeouts; the stop flag
# still refuses it any further connection.
ABORT_WAIT = 30.0
log = logging.getLogger(__name__)


def run(host: str, deep: bool, now: datetime | None = None) -> dict:
    host = normalize_host(host)
    now = now or datetime.now(timezone.utc)
    domain = intel.registrable(f"https://{host}/") or host
    cache: dict[tuple[str, str], list[str]] = {}
    # Cancellation is cooperative, at check points: once the scan is abandoned (budget spent, site
    # unreachable, timeout) steps not yet started never start, and every check point (each fetch
    # redirect hop, DNS query, TLS probe) refuses a new connection. A connection already open is not
    # interrupted; run() waits up to ABORT_WAIT for those, then returns (see ABORT_WAIT).
    stop = threading.Event()

    def fetch(*a, **k):  # checked again before every redirect hop, not only on entry
        if stop.is_set():
            raise BlockedRequest("scan abandoned")
        return safe_request(*a, cancelled=stop.is_set, **k)

    def dns(name: str, rtype: str) -> list[str]:
        if stop.is_set():
            raise BlockedRequest("scan abandoned")
        key = (name, rtype)
        if key not in cache:
            try:
                cache[key] = doh(name, rtype)
            except BudgetExceeded:
                raise  # never read a spent budget as "nothing there"
            except (BlockedRequest, ValueError, OSError):
                cache[key] = []
        return cache[key]

    def safe(fn, *a, **k):
        if stop.is_set():
            return None
        try:
            return fn(*a, **k)
        except BudgetExceeded:
            raise  # never read a spent budget as "nothing there"
        except (BlockedRequest, OSError, ValueError):
            return None

    futures = []

    def submit(fn, *a, **k):
        f = _pool.submit(fn, *a, **k)
        futures.append(f)
        return f

    try:
        f_tls = submit(safe, tls_probe, host)
        f_legacy = submit(safe, legacy_tls_accepted, host) if deep else None  # owners only, see https_checks
        f_http = submit(safe, fetch, f"http://{host}/", max_redirects=5, max_body=64_000, truncate=True)
        f_https = submit(safe, fetch, f"https://{host}/", max_redirects=5, max_body=64_000, truncate=True)
        f_email = submit(email_checks, domain, dns)
        f_dns = submit(dns_checks, domain, dns)
        f_sectxt = submit(security_txt_check, host, fetch=fetch)
        f_exp = submit(exposure_checks, host, fetch=fetch) if deep else None

        tls = f_tls.result(timeout=20)
        https_res = f_https.result(timeout=20)
        transient = tls is None or (not tls.ok and not tls.error_is_certificate)
        if transient:  # a network blip must not be reported as "HTTPS is broken"
            tls = safe(tls_probe, host) or tls
            if (tls is None or not tls.ok) and https_res is not None and https_res.status:
                # The page itself loaded over verified HTTPS, so the certificate is fine.
                tls = TLSInfo(ok=True, version=tls.version if tls else None, issuer=None)
        if tls is None:
            raise ValueError("We couldn't reach that website. Check the address.")
        legacy = f_legacy.result(timeout=20) if f_legacy else None
        checks = https_checks(host, tls, f_http.result(timeout=20), legacy, now, deep=deep)
        if https_res is not None and https_res.status and https_res.headers:
            checks += header_checks(https_res)
        checks += f_email.result(timeout=30) + f_dns.result(timeout=20)
        checks.append(f_sectxt.result(timeout=20))
        if f_exp:
            checks += f_exp.result(timeout=60)
    except BaseException:
        stop.set()
        for f in futures:
            f.cancel()  # not started yet: never starts
        _, unfinished = wait(futures, timeout=ABORT_WAIT)
        if unfinished:  # still inside one connection; ends on its socket timeout, can't connect again
            log.warning("abandoned scan left %d step(s) in flight after %.0fs", len(unfinished), ABORT_WAIT)
        raise

    s, grade = score(checks)
    return {
        "host": host, "domain": domain, "deep": deep, "coverage": "deep" if deep else "passive", "score": s, "grade": grade, "scanned_at": now.isoformat(),
        "categories": CATEGORIES,
        "checks": [asdict(ch) for ch in checks],
    }


def verify(host: str, token: str, fetch=safe_request, dns_lookup=doh) -> str | None:
    """Ownership check: TXT `_aegis-verify.<host>` or https://<host>/.well-known/aegis-verify.txt."""
    host = normalize_host(host)
    want = f"aegis-verify={token}"
    try:
        if want in dns_lookup(f"_aegis-verify.{host}", "TXT"):
            return "dns"
    except BudgetExceeded:
        raise  # never read a spent budget as "nothing there"
    except (BlockedRequest, ValueError, OSError):
        pass
    try:
        r = fetch(f"https://{host}/.well-known/aegis-verify.txt", max_redirects=0, max_body=4096)
        if r.status == 200 and want in (r.body or b"").decode("utf-8", "replace"):
            return "file"
    except BudgetExceeded:
        raise  # never read a spent budget as "nothing there"
    except BlockedRequest:
        pass
    return None
