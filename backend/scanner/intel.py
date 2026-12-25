"""Online intelligence lookups. Runs only inside the scanner worker."""
from __future__ import annotations

import json
import re
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import tldextract

from app.modules.scamcheck.data import BRANDS, URL_SHORTENERS  # pure constants, no app state
from scanner.netguard import BlockedRequest, safe_request

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


class TTLCache:
    def __init__(self, ttl: float, maxsize: int = 5000):
        self.ttl, self.maxsize = ttl, maxsize
        self._d: dict[str, tuple[float, object]] = {}
        self._lock = threading.Lock()

    def get(self, key: str):
        with self._lock:
            v = self._d.get(key)
            if v and v[0] > time.monotonic():
                return v[1]
            return None

    def set(self, key: str, value) -> None:
        with self._lock:
            if len(self._d) >= self.maxsize:
                self._d.pop(next(iter(self._d)))
            self._d[key] = (time.monotonic() + self.ttl, value)


_rdap_cache = TTLCache(ttl=24 * 3600)


def registrable(url: str) -> str:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:  # an address made to be unreadable
        return ""
    ext = _extract(host)
    return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else ""


def is_official(domain: str) -> bool:
    return any(domain in official for official in BRANDS.values())


def _is_shortener(url: str) -> bool:
    return registrable(url) in URL_SHORTENERS


# ------------------------------------------------------------------ domain age
LOOKUP_DEADLINE = 6.0  # the API stops waiting at 8 s, so a slower answer helps nobody


def domain_age(domain: str, fetch=safe_request) -> dict:
    """Registration date via RDAP (the modern, structured WHOIS)."""
    cached = _rdap_cache.get(domain)
    if cached is not None:
        return cached
    out: dict = {"created": None, "age_days": None, "registrar": None, "error": None}
    try:
        r = fetch(f"https://rdap.org/domain/{quote(domain)}", headers={"Accept": "application/rdap+json"},
                  max_redirects=3, timeout=5.0, deadline=LOOKUP_DEADLINE)
        if r.status == 404:
            out["error"] = "not_found"
        elif r.status != 200:
            out["error"] = f"http_{r.status}"
        else:
            data = json.loads(r.body)
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                    created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    out["created"] = created.date().isoformat()
                    out["age_days"] = max(0, (datetime.now(timezone.utc) - created).days)
                    break
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vcard = ent.get("vcardArray", [None, []])[1]
                    for item in vcard:
                        if item and item[0] == "fn":
                            out["registrar"] = str(item[3])[:100]
                    break
    except (BlockedRequest, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError) as e:
        out["error"] = type(e).__name__ if not isinstance(e, BlockedRequest) else str(e)
    if out["error"] in (None, "not_found"):
        _rdap_cache.set(domain, out)
    return out


# ------------------------------------------------------------------ short links
def expand_short_link(url: str, fetch=safe_request) -> dict:
    """Find where a short link leads WITHOUT visiting the destination.

    We only send requests to known shortener services and stop at the first
    hop that leaves them, so a personalised scam link is never 'clicked'.
    """
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    out: dict = {"url": url, "chain": [], "destination": None, "error": None}
    if not _is_shortener(url):
        out["error"] = "not_a_shortener"
        return out
    try:
        r = fetch(url, method="HEAD", max_redirects=5, follow_if=_is_shortener, timeout=4.0,
                  deadline=LOOKUP_DEADLINE)
        out["chain"] = [h.url for h in r.hops]
        if r.stopped_reason == "not_followed":
            out["destination"] = r.final_url
        elif r.status in (404, 410):
            out["error"] = "link_removed"
        else:
            out["error"] = "no_redirect"
    except BlockedRequest as e:
        out["error"] = str(e)
    return out


# ------------------------------------------------------------------ Google Safe Browsing (optional)
def safe_browsing(urls: list[str], api_key: str, fetch=safe_request) -> dict[str, list[str]]:
    body = json.dumps({
        "client": {"clientId": "aegis", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }).encode()
    r = fetch(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={quote(api_key)}",
              method="POST", body=body, headers={"Content-Type": "application/json"}, max_redirects=0,
              deadline=LOOKUP_DEADLINE)
    if r.status != 200:
        raise BlockedRequest(f"safe browsing http_{r.status}")
    hits: dict[str, list[str]] = {}
    try:
        for m in json.loads(r.body or b"{}").get("matches", []):
            hits.setdefault(str(m["threat"]["url"]), []).append(str(m["threatType"]))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
        raise BlockedRequest("safe browsing: unexpected response") from e
    return hits


PWNED_PREFIX = re.compile(r"^[0-9A-F]{5}$")
PWNED_LINE = re.compile(r"^[0-9A-F]{35}:[0-9]+$")


def pwned_range(prefix: str, fetch=safe_request) -> str:
    """HIBP Pwned Passwords k-anonymity range. Only a 5-hex-char SHA-1 prefix is sent;
    padding hides how many real suffixes came back. The caller compares locally."""
    if not PWNED_PREFIX.fullmatch(prefix):
        raise BlockedRequest("bad prefix")
    r = fetch(f"https://api.pwnedpasswords.com/range/{prefix}", headers={"Add-Padding": "true"},
              max_redirects=0, max_body=2_000_000, timeout=6.0)
    if r.status != 200:
        raise BlockedRequest(f"pwned http_{r.status}")
    lines = [ln.strip() for ln in (r.body or b"").decode("ascii", "replace").splitlines() if ln.strip()]
    if not lines or not all(PWNED_LINE.match(ln) for ln in lines):
        raise BlockedRequest("pwned: unexpected response")
    return "\n".join(lines)
