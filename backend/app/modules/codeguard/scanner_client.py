"""API/worker side of the Code Guard scanner contract (chat.md #97-#102).

Calls the scanner's /codeguard-verify and /codeguard-scan through the pinned internal client
(app/core/scanner_client.py: our CA only, hostname checked, no redirects, no proxy env). Sends
only the challenge's SHA-256, never the challenge. Every answer is checked against a bounded
shape before the caller sees it; anything unexpected is treated as "unavailable", never as a
result, so the API can hide findings rather than show something it can't trust.

Outcome mapping (the API decides what to show; this module never retries):
  403 -> ProofLost      definitive loss of proof or identity change: mark lost, hide findings
  429 -> Busy           another analysis, the scanner budget, or GitHub's shared rate limit:
                        try later, no state change, findings stay as they are
  422 -> InvalidRepo    not a usable public GitHub repository (message is the scanner's fixed text)
  anything else, transport errors, malformed bodies -> Unavailable (outage: hide, don't change state)
"""
from __future__ import annotations

import json
import re

import httpx

from app.core.scanner_client import scanner_client

SHA_RE = re.compile(r"[0-9a-f]{40}")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
VERIFY_TIMEOUT = 45.0   # three GitHub requests, each bounded by netguard's deadline
SCAN_TIMEOUT = 180.0    # proof + snapshot download (60 s) + analysis (60 s) + optional OSV
MAX_CHECKS = 200
MAX_TEXT = 2000
# Largest legal scan answer: 200 checks x (300+32+8+8+300+2000+2000 chars), each char at most 6
# bytes as JSON (\uXXXX escape), plus keys and the fixed top level: about 5.6 MB. Cap at 8 MiB;
# test_largest_legal_report_fits_the_byte_cap checks the arithmetic.
MAX_REPLY = 8 * 1024 * 1024


class CodeGuardError(Exception):
    pass


class ProofLost(CodeGuardError):
    pass


class Busy(CodeGuardError):
    pass


class InvalidRepo(CodeGuardError):
    pass


class Unavailable(CodeGuardError):
    pass


def _post(path: str, body: dict, timeout: float, transport=None) -> dict:
    """Same bounded read as Site Scan (app/modules/sitescan/routes.py _scanner): identity encoding
    only, wire bytes counted before the buffer grows, JSON decoded only after the cap held."""
    raw = bytearray()
    try:
        with scanner_client(timeout, transport) as c, c.stream("POST", path, json=body) as r:
            code = r.status_code
            if code in (403, 429, 422):
                pass  # the status alone is the answer; the body is not read
            elif r.headers.get("content-encoding", "identity") != "identity":
                raise Unavailable("scanner response encoded")  # no decompression of untrusted bytes
            else:
                for chunk in r.iter_bytes():  # identity only (checked above), so these are wire bytes
                    if len(raw) + len(chunk) > MAX_REPLY:
                        raise Unavailable("scanner response too large")
                    raw += chunk
    except httpx.HTTPError:
        raise Unavailable("scanner unreachable") from None
    if code == 403:
        raise ProofLost("not verified")
    if code == 429:
        raise Busy("busy")
    if code == 422:
        raise InvalidRepo("invalid repository")
    if code != 200:
        raise Unavailable(f"scanner http_{code}")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):  # malformed, or nested deep enough to exhaust the decoder
        raise Unavailable("scanner bad json") from None
    if not isinstance(data, dict):
        raise Unavailable("scanner bad json")
    return data


def _int(v) -> bool:
    return type(v) is int and v > 0


def _str(v, limit: int = MAX_TEXT) -> bool:
    return isinstance(v, str) and len(v) <= limit


def verify(repo: str, challenge_digest: str, repo_id: int | None = None, transport=None) -> dict:
    """First verification: repo_id=None. Returns {"verified", "sha", "full_name", "repo_id",
    "owner_id"}; store the ids only when verified is True."""
    if not DIGEST_RE.fullmatch(challenge_digest):
        raise ValueError("challenge_digest must be a SHA-256 hex digest")
    body = {"repo": repo, "challenge_digest": challenge_digest}
    if repo_id is not None:
        body["repo_id"] = repo_id
    d = _post("/codeguard-verify", body, VERIFY_TIMEOUT, transport)
    ok = (type(d.get("verified")) is bool and _str(d.get("full_name"), 200) and _int(d.get("repo_id"))
          and _int(d.get("owner_id")) and set(d) == {"verified", "sha", "full_name", "repo_id", "owner_id"})
    if ok and d["verified"]:
        ok = _str(d.get("sha")) and bool(SHA_RE.fullmatch(d["sha"]))
        ok = ok and (repo_id is None or d["repo_id"] == repo_id)
    elif ok:
        ok = d.get("sha") is None
    if not ok:
        raise Unavailable("scanner answer out of contract")
    return d


_CHECK_FIELDS = {"id": 300, "category": 32, "status": 8, "severity": 8, "title": 300, "detail": MAX_TEXT, "fix": MAX_TEXT}


def _check_ok(c) -> bool:
    if not isinstance(c, dict) or set(c) != set(_CHECK_FIELDS):
        return False
    if c["status"] not in ("pass", "warn", "fail", "info") or c["severity"] not in ("high", "medium", "low"):
        return False
    return all((c[k] is None and k == "fix") or _str(c[k], n) for k, n in _CHECK_FIELDS.items())


_BASE_KEYS = {"repo", "repo_id", "commit", "scanned_at", "categories", "complete", "score", "grade", "checks"}
_COMPLETE_KEYS = _BASE_KEYS | {"files", "skipped", "packages"}   # scanner.codeguard.report(), complete
_PARTIAL_KEYS = _BASE_KEYS | {"reason"}                           # scanner.codeguard.report(), partial


def _categories_ok(c) -> bool:
    return (isinstance(c, dict) and 0 < len(c) <= 16
            and all(_str(k, 32) and _str(v, 100) for k, v in c.items()))


def scan(repo: str, repo_id: int, owner_id: int, challenge_digest: str, osv_opt_in: bool = False,
         transport=None) -> dict:
    """Scan the verified repository. A complete result is bound to repo_id and one commit; a
    partial one has no score, grade or checks (the API must not grade or compare it)."""
    if not DIGEST_RE.fullmatch(challenge_digest) or not _int(repo_id) or not _int(owner_id):
        raise ValueError("scan needs the stored repo_id, owner_id and challenge digest")
    d = _post("/codeguard-scan", {"repo": repo, "repo_id": repo_id, "owner_id": owner_id,
                                  "challenge_digest": challenge_digest, "osv_opt_in": bool(osv_opt_in)},
              SCAN_TIMEOUT, transport)
    commit = d.get("commit")
    keys = _COMPLETE_KEYS if d.get("complete") is True else _PARTIAL_KEYS
    ok = (set(d) == keys and _str(d.get("repo"), 200) and _str(d.get("scanned_at"), 64) and _categories_ok(d.get("categories"))
          and d.get("repo_id") == repo_id and _str(commit) and bool(SHA_RE.fullmatch(commit))
          and type(d.get("complete")) is bool and isinstance(d.get("checks"), list))
    if ok and d["complete"]:
        ok = (all(type(d.get(k)) is int and 0 <= d[k] <= 10_000_000 for k in ("files", "skipped", "packages"))
              and type(d.get("score")) is int and 0 <= d["score"] <= 100 and d.get("grade") in ("A", "B", "C", "D", "F")
              and len(d["checks"]) <= MAX_CHECKS and all(_check_ok(c) for c in d["checks"]))
    elif ok:
        ok = _str(d.get("reason"), 200) and d.get("score") is None and d.get("grade") is None and d["checks"] == []
    if not ok:
        raise Unavailable("scanner answer out of contract")
    return d
