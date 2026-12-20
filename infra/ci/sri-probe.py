"""ONE-OFF EXPERIMENT (do not merge; chat.md #232-#233). Fetch / and /login from a running web image
with urllib (no browser), parse <script> tags, count same-origin static scripts and integrity
attributes, and compare each integrity digest with the digest of the file the server returns.
Prints counts and pass/fail only; never prints nonce values or page bodies."""
import base64
import hashlib
import sys
import urllib.request
from html.parser import HTMLParser

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:3000"


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.tags.append(dict(attrs))


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=10) as r:
        return r.status, r.headers, r.read()  # HTTPMessage: case-insensitive lookup


bad = 0
for route in ("/", "/login"):
    status, headers, body = get(route)
    csp = headers.get("Content-Security-Policy", "")
    has_nonce = "'nonce-" in csp
    p = Scripts()
    p.feed(body.decode("utf-8", "replace"))
    static = [t for t in p.tags if (t.get("src") or "").startswith("/_next/static/")]
    with_integrity = [t for t in static if t.get("integrity")]
    nonce_attr = sum(1 for t in p.tags if "nonce" in t)
    match = mismatch = 0
    for t in with_integrity:
        algo, _, want = t["integrity"].partition("-")
        _, _, js = get(t["src"])
        got = base64.b64encode(hashlib.new(algo, js).digest()).decode()
        if got == want:
            match += 1
        else:
            mismatch += 1
    print(f"{route}: HTTP {status}; CSP with nonce: {has_nonce}; script tags: {len(p.tags)} "
          f"(with nonce attribute: {nonce_attr}); same-origin static scripts: {len(static)}; "
          f"with integrity: {len(with_integrity)}; digest match: {match}; mismatch: {mismatch}")
    for t in static:
        if not t.get("integrity"):
            print(f"  {route}: no integrity on {t['src']}")
    if status != 200 or not has_nonce or not static or mismatch:
        bad = 1
sys.exit(bad)
