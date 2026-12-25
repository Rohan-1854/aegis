"""Code Guard, scanner side (Phase 5): a security check-up for a public GitHub repository whose
owner has proved control of it. Rebuilt against the Topic 4 merge conditions (chat.md #10, R1-R8),
agreed for a draft rebuild in #87-#89. Runs only in the scanner worker; all network access goes
through netguard.

Order of work, and why:
  1. R1 - no source before proof. Read the repository's metadata and check its immutable numeric
     id against the id the owner registered (a renamed or replaced repository fails). Resolve the
     default branch to ONE commit SHA, then read a single fixed proof file at that commit. Only if
     it holds `aegis-verify=<token>` is anything else read, and everything after is bound to that
     SHA (the snapshot): the tarball is requested for that SHA and its top folder must name it.
  2. R2-R5 - bounded, isolated parsing. The tarball is parsed in a separate process that gets only
     bytes (no network), under a hard deadline the parent enforces by killing it, with OS memory
     and CPU limits where the platform has them. Every decompressed byte is counted as it is read,
     tar headers and skipped members included, before tarfile sees it. Hitting any cap or the
     deadline makes the result partial: no score, no grade, no checks.
  3. R6 - reports name the kind of secret, the file and the line, never any part of the value,
     its prefix or its length.
  4. R7 - no GitHub token is used (public repositories only), nothing is validated against a
     provider, and dependency names and versions go to OSV.dev only when the owner opted in.
No repository code is ever executed and nothing is written to disk.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import math
import multiprocessing as mp
import re
import tarfile
import threading
import time
from collections import deque
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Iterable
from urllib.parse import quote, urlsplit

from scanner.netguard import BlockedRequest, safe_request
from scanner.sitescan import Check, score

API = "https://api.github.com"
CODELOAD = "codeload.github.com"
GH_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
PROOF_PATH = ".well-known/aegis-verify.txt"  # same path and format as Site Scan's file proof
PROOF_MAX = 4096

# Memory budget (chat.md #96): the scanner container has mem_limit 256m (infra/docker-compose.yml).
# The parent holds at most one tarball (MAX_TARBALL) because only one analysis runs at a time
# (_GATE); the child gets a copy, streams it (nothing extracted), keeps only bounded lockfile and
# workflow text, and is capped by RLIMIT_AS (CHILD_MEMORY) on Linux.
MAX_TARBALL = 16 * 1024 * 1024        # compressed download
MAX_EXPANDED = 64 * 1024 * 1024       # every decompressed byte, tar headers and skipped files included
MAX_RETAINED_LOCK = 8 * 1024 * 1024   # lockfile text kept for dependency parsing
MAX_RETAINED_WORKFLOW = 2 * 1024 * 1024
MAX_MEMBERS = 40_000                  # tar members of any type
MAX_FILE = 1024 * 1024                # larger files are listed as skipped, not read
MAX_REPO_KB = 2_000_000               # GitHub's `size` is in KB
MAX_PACKAGES = 3000
MAX_VULN_DETAILS = 150
ANALYSIS_DEADLINE = 60.0              # parent kills the parser after this many seconds
CHILD_MEMORY = 160 * 1024 * 1024      # RLIMIT_AS where available (Linux); CI runs the child under it
SKIP_DIRS = {"node_modules", "vendor", ".git", "dist", "build", ".next", "__pycache__", ".venv", "venv", "third_party"}
SHA_RE = re.compile(r"[0-9a-f]{40}")

CATEGORIES = {
    "secrets": "Leaked secrets",
    "dependencies": "Vulnerable dependencies",
    "workflows": "GitHub Actions",
    "hygiene": "Security housekeeping",
}

NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")


class Partial(Exception):
    """A cap or the deadline was hit: the result is incomplete and must not be graded."""


class Busy(BlockedRequest):
    """Another Code Guard analysis holds the gate: try later (scanner answers 429)."""


_GATE = threading.BoundedSemaphore(1)  # one archive in memory and one parser child per process


class GitHubBudget:
    """Scanner-wide cap on api.github.com requests (chat.md #97/#98).

    GitHub allows 60 unauthenticated REST requests an hour per originating IP and says its
    `x-ratelimit-*` headers are authoritative
    (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api). We charge
    each request BEFORE sending it against a policy cap of 50 an hour, and stop earlier when
    GitHub says so: `x-ratelimit-remaining` at or below RESERVE (10, left for anything else
    sharing the egress IP) holds until `x-ratelimit-reset`; EVERY 403/429 holds until
    `retry-after`, else the reset time, else a full hour. Nothing here retries.

    This is a per-running-process policy, not a deployment-wide guarantee: the counter is in
    memory and starts empty after a restart, and replicas would each have their own. Run one
    scanner instance; GitHub's own headers are the additional stop (chat.md #100)."""

    RESERVE = 10

    def __init__(self, per_hour: int = 50, now=time.time):
        self.per_hour, self._now = per_hour, now
        self._sent: deque[float] = deque()
        self._hold_until = 0.0
        self._lock = threading.Lock()

    def take(self) -> None:
        with self._lock:
            now = self._now()
            if now < self._hold_until:
                raise GitHubBudgetSpent("github rate limit hold")
            while self._sent and now - self._sent[0] >= 3600:
                self._sent.popleft()
            if len(self._sent) >= self.per_hour:
                raise GitHubBudgetSpent("github request budget spent")
            self._sent.append(now)

    def observe(self, r) -> None:
        def num(name):
            try:
                return float(r.header(name)) if r.header(name) is not None else None
            except ValueError:
                return None
        now = self._now()
        hold = 0.0
        remaining, reset, retry_after = num("x-ratelimit-remaining"), num("x-ratelimit-reset"), num("retry-after")
        if remaining is not None and remaining <= self.RESERVE:
            hold = reset if reset is not None else now + 3600
        if r.status in (403, 429):
            hold = max(hold, now + retry_after if retry_after is not None else reset if reset is not None else now + 3600)
        if hold:
            with self._lock:
                self._hold_until = max(self._hold_until, min(hold, now + 3600))


class GitHubBudgetSpent(BlockedRequest):
    """No GitHub request was sent: the budget or a GitHub hold says wait (scanner answers 503)."""


GITHUB_BUDGET = GitHubBudget()


def _gh(fetch, url: str, **kw):
    """Every api.github.com request goes through here: charged first, headers observed after."""
    GITHUB_BUDGET.take()
    r = fetch(url, **kw)
    GITHUB_BUDGET.observe(r)
    if r.status in (403, 429):
        # GitHub's rate limit for our egress IP (shared by every tenant), not a fact about this
        # repository: report it as the shared budget being spent, so the API shows "busy" and
        # doesn't hide one tenant's findings because of other tenants' load (chat.md #105).
        raise GitHubBudgetSpent("github rate limited")
    return r
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
PROOF_LINE = re.compile(r"aegis-verify=([A-Za-z0-9_-]{20,64})")


def parse_repo(raw: str) -> str:
    """'owner/name' or a github.com URL -> 'owner/name' (case preserved)."""
    s = (raw or "").strip()[:300]
    if "://" in s or s.lower().startswith("github.com/"):
        if "://" not in s:
            s = "https://" + s
        p = urlsplit(s)
        if (p.hostname or "").lower() not in ("github.com", "www.github.com"):
            raise ValueError("Only GitHub repositories are supported for now.")
        s = p.path
    parts = [x for x in s.strip("/").split("/") if x][:2]
    if len(parts) != 2:
        raise ValueError("Use the form owner/repository, e.g. octocat/hello-world.")
    owner, name = parts[0], parts[1].removesuffix(".git")
    if not NAME.fullmatch(owner) or not REPO.fullmatch(name) or name in (".", ".."):
        raise ValueError("That doesn't look like a GitHub repository.")
    return f"{owner}/{name}"


# ------------------------------------------------------------------ R1: identity, snapshot, proof
def repo_meta(full: str, fetch=safe_request) -> dict:
    """Metadata of a public repository, type-checked. No Authorization header is ever sent (R7)."""
    r = _gh(fetch, f"{API}/repos/{full}", headers=GH_HEADERS, max_redirects=0, max_body=200_000, timeout=10)
    if r.status in (301, 404):
        raise ValueError("We couldn't find that public repository.")
    if r.status in (403, 429):
        raise BlockedRequest("github rate limit")
    if r.status != 200:
        raise BlockedRequest(f"github http_{r.status}")
    try:
        m = json.loads(r.body)
    except ValueError:
        raise BlockedRequest("github bad json") from None
    if not isinstance(m, dict):
        raise BlockedRequest("github bad json")
    fields = {"id": int, "full_name": str, "default_branch": str, "private": bool, "archived": bool, "size": int}
    if any(type(m.get(k)) is not t for k, t in fields.items()):  # bool is not accepted for int
        raise BlockedRequest("github unexpected metadata")
    owner = m.get("owner")  # Simple User; `id` is required int64 (same docs page)
    if not isinstance(owner, dict) or type(owner.get("id")) is not int:
        raise BlockedRequest("github unexpected metadata")
    if m["private"]:
        raise ValueError("Code Guard checks public repositories only.")
    if m["size"] > MAX_REPO_KB:
        raise ValueError("That repository is too large to check (over 2 GB).")
    return {**{k: m[k] for k in fields}, "owner_id": owner["id"]}


def head_sha(full: str, branch: str, fetch=safe_request) -> str:
    """Resolve the default branch to one commit. `application/vnd.github.sha` returns only the
    commit's object ID; branches are given as `heads/<name>`
    (https://docs.github.com/en/rest/commits/commits#get-a-commit)."""
    r = _gh(fetch, f"{API}/repos/{full}/commits/heads/{quote(branch, safe='/')}",
              headers={**GH_HEADERS, "Accept": "application/vnd.github.sha"},
              max_redirects=0, max_body=128, timeout=10)
    sha = (r.body or b"").decode("ascii", "replace").strip()
    if r.status != 200 or not SHA_RE.fullmatch(sha):
        raise BlockedRequest(f"github commit http_{r.status}")
    return sha


def proof_present(full: str, sha: str, digest: str, fetch=safe_request) -> bool:
    """Read the one fixed proof file at the snapshot commit (raw media type,
    https://docs.github.com/en/rest/repos/contents#get-repository-content) and compare the
    SHA-256 of its `aegis-verify=<challenge>` value with `digest`: the scanner never holds the raw
    challenge (chat.md #96). Only 404 means "no proof"; any other non-200 (rate limit 403/429,
    5xx, anything unexpected) raises BlockedRequest, i.e. try later, never "not verified".
    Whether `ref` accepts a full SHA is not stated in the docs (UNVERIFIED)."""
    if not DIGEST_RE.fullmatch(digest):
        raise ValueError("bad challenge digest")
    r = _gh(fetch, f"{API}/repos/{full}/contents/{PROOF_PATH}?ref={sha}",
              headers={**GH_HEADERS, "Accept": "application/vnd.github.raw+json"},
              max_redirects=0, max_body=PROOF_MAX, timeout=10)
    if r.status == 404:
        return False
    if r.status != 200:
        raise BlockedRequest(f"github proof http_{r.status}")
    for line in (r.body or b"").decode("utf-8", "replace").splitlines():
        m = PROOF_LINE.fullmatch(line.strip())
        if m and hmac.compare_digest(hashlib.sha256(m.group(1).encode()).hexdigest(), digest):
            return True
    return False


def verify(raw: str, repo_id: int | None, digest: str, fetch=safe_request) -> dict:
    """Ownership check bound to one commit. Returns {"verified", "sha", "full_name", "repo_id",
    "owner_id"}. On first verification the API doesn't know the ids yet and sends repo_id=None;
    it stores the returned repo_id and owner_id only when verified is True, and every later scan
    must match both (chat.md #102). When repo_id is given, a different repository fails. Reads
    no source and no archive."""
    full = parse_repo(raw)
    meta = repo_meta(full, fetch)
    base = {"verified": False, "sha": None, "full_name": meta["full_name"], "repo_id": meta["id"],
            "owner_id": meta["owner_id"]}
    if repo_id is not None and meta["id"] != repo_id:
        return base
    sha = head_sha(full, meta["default_branch"], fetch)
    if not proof_present(full, sha, digest, fetch):
        return base
    return {**base, "verified": True, "sha": sha}


def fetch_snapshot(full: str, sha: str, fetch=safe_request) -> bytes:
    """Tarball of exactly `sha`. The API answers with a redirect whose target the docs don't
    name (https://docs.github.com/en/rest/repos/contents#download-a-repository-archive-tar), so
    one hop is allowed and only to https://codeload.github.com; anything else is refused."""
    def only_codeload(url: str) -> bool:
        p = urlsplit(url)
        return p.scheme == "https" and (p.hostname or "").lower() == CODELOAD and p.port in (None, 443)

    t = _gh(fetch, f"{API}/repos/{full}/tarball/{sha}", headers=GH_HEADERS, max_redirects=1, follow_if=only_codeload,
              max_body=MAX_TARBALL, timeout=30, deadline=60.0)
    if t.status != 200:
        raise BlockedRequest(f"tarball http_{t.status}")
    return t.body


# ------------------------------------------------------------------ R2-R5: counted, bounded parsing
class _Counted(io.RawIOBase):
    """Decompresses and counts every byte handed to tarfile, so headers, padding and the bytes of
    skipped members all count toward MAX_EXPANDED before tarfile parses them."""

    def __init__(self, tar_gz: bytes, limit: int | None = None):
        self._gz = gzip.GzipFile(fileobj=io.BytesIO(tar_gz), mode="rb")
        self.limit, self.seen = (MAX_EXPANDED if limit is None else limit), 0

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        want = min(len(b), 1024 * 1024, self.limit - self.seen + 1)
        try:
            data = self._gz.read(want)
        except (OSError, EOFError, zlib.error):
            raise Partial("corrupt archive") from None
        self.seen += len(data)
        if self.seen > self.limit:
            raise Partial("expanded size cap")
        b[:len(data)] = data
        return len(data)


def iter_files(tar_gz: bytes, sha: str) -> Iterable[tuple[str, bytes | None]]:
    """Yield (path, content) for regular files; content None when skipped (too big or binary).
    Streamed in memory: no extraction, so paths can't escape, and links are never followed."""
    members = 0
    try:
        with tarfile.open(fileobj=io.BufferedReader(_Counted(tar_gz)), mode="r|") as tar:
            for m in tar:
                members += 1
                if members > MAX_MEMBERS:
                    raise Partial("member cap")
                top, _, path = m.name.partition("/")
                if not top.endswith("-" + sha[:7]):  # GitHub names the folder <owner>-<repo>-<short sha>
                    raise Partial("archive is not the verified snapshot")
                if not m.isfile() or not path:
                    continue
                if any(p in SKIP_DIRS for p in path.split("/")[:-1]):
                    continue
                if m.size > MAX_FILE:
                    yield path, None
                    continue
                f = tar.extractfile(m)
                data = f.read(MAX_FILE + 1) if f else b""
                yield path, (None if b"\x00" in data[:8000] else data)
    except tarfile.TarError:
        raise Partial("corrupt archive") from None


# ------------------------------------------------------------------ R6: secrets, reported without values
SECRET_RULES: list[tuple[str, str, re.Pattern]] = [
    ("AWS access key", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", "high", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b")),
    ("Slack token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,255}")),
    ("Stripe live key", "high", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,255}")),
    ("Google API key", "medium", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("OpenAI API key", "high", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,255}T3BlbkFJ[A-Za-z0-9_-]{20,255}")),
    ("Anthropic API key", "high", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,255}")),
    ("Telegram bot token", "high", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("Private key", "high", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("Database URL with password", "high",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@\"']{1,64}:[^@\s/\"']{6,200}@")),
]
GENERIC = re.compile(r"""(?i)\b[A-Za-z0-9_]{0,64}(?:password|passwd|secret|api_?key|access_?token|auth_?token|private_?key)\s{0,8}[:=]\s{0,8}["']([^"'\s]{12,200})["']""")
PLACEHOLDER = re.compile(r"(?i)(example|sample|dummy|changeme|change_me|placeholder|your[_-]|xxxx|\*\*\*|<|\$\{|\{\{|process\.env|os\.environ|getenv|redacted|test|fake|insert|replace)")
LOCKISH = re.compile(r"(?i)\.(min\.js|map|lock|svg|snap)$|(?:^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|go\.sum)$")
TESTISH = re.compile(r"(?i)(?:^|/)(tests?|__tests__|spec|fixtures?|testdata|examples?|docs?)/|[._-](test|spec)\.")
MAX_LINE = 2000
PIECE_OVERLAP = 600
SHORTEST_SECRET = 15  # "xoxb-" and ten characters: no pattern here matches anything shorter


def entropy(s: str) -> float:
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def _pieces(line: str) -> list[str]:
    if len(line) <= MAX_LINE:
        return [line]
    return [line[i:i + MAX_LINE] for i in range(0, len(line), MAX_LINE - PIECE_OVERLAP)]


def secret_hits(path: str, text: str) -> list[tuple[str, str, int]]:
    """(kind, severity, line) per match. Values never leave this function (R6)."""
    hits = []
    test_file = bool(TESTISH.search(path))
    for ln, line in enumerate(text.splitlines(), 1):
        if len(line) < SHORTEST_SECRET:
            continue
        # Long lines (a key file saved as one line) are read in overlapping pieces; each piece keeps
        # the patterns' work bounded, and the overlap is longer than any secret they look for.
        for piece in _pieces(line):
            for kind, sev, rx in SECRET_RULES:
                if rx.search(piece):
                    hits.append((kind, "low" if test_file else sev, ln))
        if len(line) > MAX_LINE:
            continue
        m = GENERIC.search(line)
        if m and not test_file and not PLACEHOLDER.search(m.group(1)) and entropy(m.group(1)) >= 3.5:
            hits.append(("Possible password or key in a setting", "medium", ln))
    return hits


class SecretScan:
    """Scans one file at a time, so file contents can be dropped as soon as they're checked."""

    MAX_FINDINGS = 50

    def __init__(self):
        self.out: list[Check] = []
        self.files = 0

    def add(self, path: str, data: bytes) -> None:
        self.files += 1
        if LOCKISH.search(path) or len(self.out) >= self.MAX_FINDINGS:
            return
        seen = set()
        for kind, sev, ln in secret_hits(path, data.decode("utf-8", "replace")):
            if (kind, ln) in seen:
                continue
            seen.add((kind, ln))
            self.out.append(Check(f"secret:{path}:{ln}", "secrets", "warn" if sev == "low" else "fail", sev, f"{kind} in {path}",
                                  f"Line {ln} looks like a {kind.lower()}. We don't store or show any part of it."
                                  + (" It's in a test or example file, so it may be fake." if sev == "low" else ""),
                                  "Treat it as stolen: revoke or rotate it with the provider now. Then remove it from the code and "
                                  "load it from an environment variable or secret store. Deleting the line isn't enough: it stays in git history."))
            if len(self.out) >= self.MAX_FINDINGS:
                return

    def checks(self) -> list[Check]:
        if self.out:
            return self.out
        return [Check("secrets", "secrets", "pass", "high", "No leaked secrets found",
                      f"Checked {self.files} text files for API keys, tokens, private keys and passwords.")]


def secret_checks(files: list[tuple[str, bytes]]) -> list[Check]:
    scan = SecretScan()
    for path, data in files:
        scan.add(path, data)
    return scan.checks()


# ------------------------------------------------------------------ dependencies (OSV only on opt-in, R7)
LOCKFILE = re.compile(r"(?i)(?:^|/)(package-lock\.json|requirements[\w.-]{0,64}\.txt|poetry\.lock|uv\.lock|Cargo\.lock|go\.mod)$")
REQ_LINE = re.compile(r"[ \t]{0,64}([A-Za-z0-9._-]{1,200})(?:\[[^\]\n]{0,200}\])?[ \t]{0,64}==[ \t]{0,64}([A-Za-z0-9.+!_-]{1,100})")
TOML_PKG = re.compile(r'\[\[package\]\][ \t]*\r?\nname[ \t]*=[ \t]*"([^"\n]{1,200})"[ \t]*\r?\nversion[ \t]*=[ \t]*"([^"\n]{1,100})"')
GO_REQ = re.compile(r"^[ \t]{0,64}(?:require[ \t]+)?([a-z0-9.\-]{1,200}\.[a-z]{2,63}/[^\s]{1,300})[ \t]+(v[0-9][^\s]{0,100})", re.M)


def parse_dependencies(files: dict[str, bytes]) -> list[tuple[str, str, str, str]]:
    """Return (ecosystem, name, version, manifest path)."""
    deps: set[tuple[str, str, str, str]] = set()
    for path, data in files.items():
        base = path.rsplit("/", 1)[-1]
        text = data.decode("utf-8", "replace")
        try:
            if base == "package-lock.json":
                j = json.loads(text)
                if not isinstance(j, dict):
                    continue
                for key, info in (j.get("packages") or {}).items():
                    if isinstance(key, str) and "node_modules/" in key and isinstance(info, dict) \
                            and isinstance(info.get("version"), str) and not info.get("link"):
                        deps.add(("npm", key.rsplit("node_modules/", 1)[1], info["version"], path))
                if not j.get("packages"):
                    stack = [j.get("dependencies")]
                    while stack and len(deps) < MAX_PACKAGES:  # iterative: no recursion depth from input
                        d = stack.pop()
                        for name, info in (d.items() if isinstance(d, dict) else []):
                            if isinstance(info, dict) and isinstance(info.get("version"), str):
                                deps.add(("npm", str(name), info["version"], path))
                                stack.append(info.get("dependencies"))
            elif re.fullmatch(r"(?i)requirements[\w.-]{0,64}\.txt", base):
                for line in text.splitlines():
                    m = REQ_LINE.match(line[:MAX_LINE])
                    if m:
                        deps.add(("PyPI", m[1].lower().replace("_", "-"), m[2], path))
            elif base in ("poetry.lock", "Cargo.lock", "uv.lock"):
                eco = "crates.io" if base == "Cargo.lock" else "PyPI"
                for m in TOML_PKG.finditer(text):
                    deps.add((eco, m[1], m[2], path))
            elif base == "go.mod":
                for m in GO_REQ.finditer(text):
                    deps.add(("Go", m[1], m[2], path))
        except (ValueError, AttributeError, RecursionError):
            continue
        if len(deps) >= MAX_PACKAGES:
            break
    return sorted(deps)[:MAX_PACKAGES]


def _osv_severity(v: dict) -> str:
    s = str((v.get("database_specific") or {}).get("severity", "")).upper()
    return {"CRITICAL": "high", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}.get(s, "medium")


def _fixed_in(v: dict, eco: str, name: str) -> str | None:
    for a in v.get("affected") or []:
        if not isinstance(a, dict):
            continue
        pkg = a.get("package") if isinstance(a.get("package"), dict) else {}
        if pkg.get("ecosystem") == eco and str(pkg.get("name", "")).lower() == name.lower():
            for r in a.get("ranges") or []:
                for e in (r.get("events") or []) if isinstance(r, dict) else []:
                    if isinstance(e, dict) and isinstance(e.get("fixed"), str):
                        return e["fixed"]
    return None


def osv_lookup(deps: list[tuple[str, str, str, str]], fetch=safe_request) -> dict[tuple[str, str, str], list[dict]]:
    """Map (eco, name, version) -> vuln details. Sends package names and versions to api.osv.dev:
    callers pass `osv_opt_in=True` only when the owner agreed to that (R7)."""
    found: dict[tuple[str, str, str], list[str]] = {}
    uniq = sorted({(e, n, v) for e, n, v, _ in deps})
    for i in range(0, len(uniq), 500):
        batch = uniq[i:i + 500]
        body = json.dumps({"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in batch]}).encode()
        r = fetch("https://api.osv.dev/v1/querybatch", method="POST", body=body, headers={"Content-Type": "application/json"},
                  max_redirects=0, max_body=5_000_000, timeout=20)
        if r.status != 200:
            raise BlockedRequest(f"osv http_{r.status}")
        for key, res in zip(batch, json.loads(r.body).get("results", [])):
            ids = [x["id"] for x in (res or {}).get("vulns", []) if isinstance(x, dict) and isinstance(x.get("id"), str)]
            if ids:
                found[key] = ids
    ids = sorted({i for v in found.values() for i in v})[:MAX_VULN_DETAILS]

    def detail(vid: str) -> tuple[str, dict]:
        try:
            r = fetch(f"https://api.osv.dev/v1/vulns/{quote(vid)}", max_redirects=0, max_body=2_000_000, timeout=10)
            d = json.loads(r.body) if r.status == 200 else None
            return vid, d if isinstance(d, dict) else {"id": vid}
        except (BlockedRequest, ValueError):
            return vid, {"id": vid}

    with ThreadPoolExecutor(max_workers=8) as pool:
        details = dict(pool.map(detail, ids))
    return {k: [details.get(i, {"id": i}) for i in v] for k, v in found.items()}


def _vkey(v: str):
    return [int(x) if x.isdigit() else -1 for x in re.split(r"[.\-+]", v.lstrip("v"))[:4]]


def dependency_checks(deps: list[tuple[str, str, str, str]], vulns: dict | None, opted_in: bool) -> list[Check]:
    if not deps:
        return [Check("deps", "dependencies", "info", "medium", "No supported lockfiles found",
                      "We read package-lock.json, requirements*.txt (pinned), poetry.lock, uv.lock, Cargo.lock and go.mod.",
                      "Commit a lockfile so everyone installs the exact versions you tested, and so they can be checked.")]
    if not opted_in:
        return [Check("deps", "dependencies", "info", "medium", "Dependencies not checked",
                      f"Found {len(deps)} packages. Checking them sends their names and versions to OSV.dev, "
                      "a public vulnerability database, so we only do it if you turn that on.")]
    if vulns is None:
        return [Check("deps", "dependencies", "info", "medium", "Couldn't check dependencies right now",
                      f"Found {len(deps)} packages, but the vulnerability database didn't answer. Try again later.")]
    where = {(e, n, v): p for e, n, v, p in deps}
    out = []
    for (eco, name, ver), vs in sorted(vulns.items(), key=lambda kv: -max(2 if _osv_severity(v) == "high" else 1 for v in kv[1])):
        sev = "high" if any(_osv_severity(v) == "high" for v in vs) else "medium" if any(_osv_severity(v) == "medium" for v in vs) else "low"
        fixes = [f for f in (_fixed_in(v, eco, name) for v in vs) if f]
        ids = ", ".join(sorted({str(v.get("id")) for v in vs})[:4])
        out.append(Check(f"dep:{eco}:{name}", "dependencies", "fail" if sev != "low" else "warn", sev,
                         f"{name} {ver} has {len(vs)} known {'vulnerability' if len(vs) == 1 else 'vulnerabilities'}",
                         f"{ids} · {where.get((eco, name, ver), '')}".strip(),
                         f"Upgrade {name} to {max(fixes, key=_vkey)} or later." if fixes else
                         f"No fixed version yet: check whether you use the affected feature, or replace {name}."))
        if len(out) >= 60:
            break
    if not out:
        out.append(Check("deps", "dependencies", "pass", "high", "No known vulnerable dependencies",
                         f"Checked {len(deps)} packages against the OSV.dev vulnerability database."))
    return out


# ------------------------------------------------------------------ GitHub Actions
UNTRUSTED = re.compile(r"\$\{\{\s{0,8}github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|"
                       r"comment\.body|review\.body|review_comment\.body|pages\.[^}]{0,200}page_name|commits\.[^}]{0,200}\.(?:message|author\.(?:email|name))|"
                       r"head_commit\.(?:message|author\.(?:email|name))|discussion\.(?:title|body))|head_ref)\s{0,8}\}\}")
USES = re.compile(r"^\s{0,64}-?\s{0,8}uses:\s{0,8}['\"]?([^@\s'\"]{1,300})@([^\s'\"#]{1,300})")
RUN_KEY = re.compile(r"^(\s{0,64}-?\s{0,8})run:")
WORKFLOW = re.compile(r"\.github/workflows/[^/]{1,200}\.ya?ml")


def workflow_checks(files: dict[str, bytes]) -> list[Check]:
    wfs = {p: d.decode("utf-8", "replace") for p, d in files.items() if WORKFLOW.fullmatch(p)}
    if not wfs:
        return [Check("workflows", "workflows", "info", "low", "No GitHub Actions workflows", "Nothing to check.")]
    out: list[Check] = []
    unpinned: list[str] = []
    no_perms: list[str] = []
    for path, text in wfs.items():
        name = path.rsplit("/", 1)[-1]
        run_indent: int | None = None
        for ln, line in enumerate(text.splitlines(), 1):
            if len(line) > MAX_LINE:
                continue
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if run_indent is not None and stripped and indent <= run_indent:
                run_indent = None
            m = RUN_KEY.match(line)
            if m:
                run_indent = len(m.group(1))
            if run_indent is not None and UNTRUSTED.search(line):
                out.append(Check(f"wf-inject:{path}:{ln}", "workflows", "fail", "high", f"Script injection risk in {name}",
                                 f"Line {ln} puts text that anyone can write (an issue title, PR body, branch name…) straight "
                                 "into a shell script. An attacker can run commands with your workflow's token and secrets.",
                                 "Pass it through an environment variable instead: env: TITLE: ${{ github.event.issue.title }} "
                                 "and use \"$TITLE\" in the script."))
            u = USES.match(line)
            if u and not u.group(1).startswith(("./", "docker://")):
                owner = u.group(1).split("/")[0].lower()
                if not SHA_RE.fullmatch(u.group(2)) and owner not in ("actions", "github"):
                    unpinned.append(f"{u.group(1)}@{u.group(2)} ({name})")
            if re.match(r"^\s{0,64}runs-on:\s{0,8}\[?\s{0,8}['\"]?self-hosted", line):
                out.append(Check(f"wf-selfhosted:{path}", "workflows", "warn", "medium", f"Self-hosted runner in a public repo ({name})",
                                 "Pull requests from strangers may be able to run code on your own machine.",
                                 "Use GitHub-hosted runners for public repos, or require approval for all outside contributors."))
        if re.search(r"(?m)^\s{0,64}pull_request_target\s{0,8}:|^on:[^\n]{0,500}pull_request_target", text) and \
                re.search(r"ref:\s{0,8}\$\{\{\s{0,8}github\.event\.pull_request\.head\.(sha|ref)", text):
            out.append(Check(f"wf-prt:{path}", "workflows", "fail", "high", f"Untrusted code runs with secrets ({name})",
                             "This workflow uses pull_request_target and checks out the pull request's code. Anyone who opens "
                             "a pull request can run code with access to your secrets and a write token.",
                             "Use the pull_request trigger for building/testing PR code, or never check out the PR head in pull_request_target."))
        if re.search(r"(?m)^permissions:\s{0,8}write-all", text):
            out.append(Check(f"wf-writeall:{path}", "workflows", "fail", "medium", f"Workflow token can write everything ({name})",
                             "permissions: write-all gives every step full write access to the repository.",
                             "Grant only what's needed, e.g. permissions: contents: read"))
        elif not re.search(r"(?m)^\s{0,64}permissions:", text):
            no_perms.append(name)
    if unpinned:
        out.append(Check("wf-unpinned", "workflows", "warn", "medium", f"{len(unpinned)} third-party action(s) not pinned to a commit",
                         "; ".join(unpinned[:5]) + ("…" if len(unpinned) > 5 else "") +
                         ". If that action's owner is hacked, a tag can be moved to malicious code that runs with your secrets.",
                         "Pin to the full commit SHA, e.g. uses: owner/action@<40-char sha> # v1.2.3 (Dependabot can keep pins updated)."))
    if no_perms:
        out.append(Check("wf-perms", "workflows", "warn", "low", "Workflow token permissions not limited",
                         f"{', '.join(no_perms[:5])} use the repository's default token permissions.",
                         "Add permissions: contents: read at the top of each workflow and grant more per job only where needed."))
    if not out:
        out.append(Check("workflows", "workflows", "pass", "high", "Workflows look safe", f"Checked {len(wfs)} workflow file(s)."))
    return out


# ------------------------------------------------------------------ housekeeping
ENV_FILE = re.compile(r"(?:^|/)\.env(?:\.(?:local|production|prod|dev|development))?$")


def hygiene_checks(paths: list[str], archived: bool, has_deps: bool) -> list[Check]:
    low = {p.lower() for p in paths}
    out = []
    envs = [p for p in paths if ENV_FILE.search(p)]
    if envs:
        out.append(Check("env-file", "hygiene", "fail", "high", "Environment file committed",
                         f"{', '.join(envs[:3])}. These usually hold passwords and keys.",
                         "Rotate anything in it, delete it from the repo, and add .env to .gitignore (commit a .env.example instead)."))
    if low & {"security.md", ".github/security.md", "docs/security.md"}:
        out.append(Check("security-md", "hygiene", "pass", "low", "Security policy published", "SECURITY.md tells people how to report problems."))
    else:
        out.append(Check("security-md", "hygiene", "warn", "low", "No security policy",
                         "Without SECURITY.md, people who find a vulnerability don't know how to tell you privately.",
                         "Add SECURITY.md with a contact address, and turn on private vulnerability reporting in the repo settings."))
    if low & {".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json", ".renovaterc", ".renovaterc.json"}:
        out.append(Check("updates", "hygiene", "pass", "medium", "Automatic dependency updates are on", "Dependabot or Renovate is configured."))
    elif has_deps:
        out.append(Check("updates", "hygiene", "warn", "medium", "No automatic dependency updates",
                         "Security fixes in your dependencies won't reach you unless someone updates them by hand.",
                         "Add .github/dependabot.yml (GitHub's free tool) to get pull requests for updates."))
    if archived:
        out.append(Check("archived", "hygiene", "info", "low", "Repository is archived", "It no longer receives updates."))
    return out


# ------------------------------------------------------------------ isolated analysis
def parse_snapshot(tar_gz: bytes, sha: str) -> dict:
    """Pure function of the bytes (no network): runs in the child process."""
    locks: dict[str, bytes] = {}
    workflows: dict[str, bytes] = {}
    kept = {"lock": 0, "workflow": 0}
    paths: list[str] = []
    skipped = 0
    secrets = SecretScan()
    for path, data in iter_files(tar_gz, sha):
        paths.append(path)
        if data is None:
            skipped += 1
            continue
        secrets.add(path, data)  # then the content is dropped unless it's needed below
        for kind, store, cap, wanted in (("lock", locks, MAX_RETAINED_LOCK, LOCKFILE.search(path)),
                                         ("workflow", workflows, MAX_RETAINED_WORKFLOW, WORKFLOW.fullmatch(path))):
            if wanted:
                kept[kind] += len(data)
                if kept[kind] > cap:
                    raise Partial(f"{kind} text cap")
                store[path] = data
    deps = parse_dependencies(locks)
    checks = secrets.checks() + workflow_checks(workflows)
    return {"paths": paths, "skipped": skipped, "deps": deps, "checks": [asdict(c) for c in checks]}


def _limit_child() -> None:
    try:
        import resource  # POSIX only; on other platforms the parent's deadline is the only bound
    except ImportError:
        return
    resource.setrlimit(resource.RLIMIT_AS, (CHILD_MEMORY, CHILD_MEMORY))
    cpu = int(ANALYSIS_DEADLINE) + 5
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))


def _child(tar_gz: bytes, sha: str, conn) -> None:
    try:
        _limit_child()
        conn.send(("ok", parse_snapshot(tar_gz, sha)))
    except Partial as e:
        conn.send(("partial", str(e)))
    except MemoryError:
        conn.send(("partial", "memory cap"))
    finally:
        conn.close()


def analyse_isolated(tar_gz: bytes, sha: str, deadline: float = ANALYSIS_DEADLINE, target=_child) -> dict:
    """Run parse_snapshot in a separate process; the parent kills it at the deadline (R2-R5).
    Returns {"complete": True, ...} or {"complete": False, "reason": str}."""
    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=target, args=(tar_gz, sha, child), daemon=True)
    proc.start()
    child.close()
    try:
        if not parent.poll(deadline):
            return {"complete": False, "reason": "time limit"}
        try:
            kind, value = parent.recv()
        except (EOFError, OSError):
            return {"complete": False, "reason": "parser stopped"}
        if kind != "ok":
            return {"complete": False, "reason": str(value)}
        return {"complete": True, **value}
    finally:
        if proc.is_alive():
            proc.kill()
        proc.join(5)
        parent.close()


# ------------------------------------------------------------------ run
def report(meta: dict, sha: str, parsed: dict, vulns: dict | None, opted_in: bool) -> dict:
    base = {"repo": meta["full_name"], "repo_id": meta["id"], "commit": sha,
            "scanned_at": datetime.now(timezone.utc).isoformat(), "categories": CATEGORIES}
    if not parsed.get("complete"):
        # Partial: no score, no grade and no checks, so nothing can improve or regress (R5).
        return {**base, "complete": False, "reason": parsed.get("reason", "incomplete"), "score": None, "grade": None, "checks": []}
    checks = [Check(**c) for c in parsed["checks"]]
    checks += dependency_checks(parsed["deps"], vulns, opted_in)
    checks += hygiene_checks(parsed["paths"], meta["archived"], bool(parsed["deps"]))
    s, grade = score(checks)
    return {**base, "complete": True, "score": s, "grade": grade, "files": len(parsed["paths"]),
            "skipped": parsed["skipped"], "packages": len(parsed["deps"]),
            "checks": [_bounded(asdict(c)) for c in checks[:MAX_REPORT_CHECKS]]}


MAX_REPORT_CHECKS = 200
_FIELD_LIMITS = {"id": 300, "category": 32, "status": 8, "severity": 8, "title": 300, "detail": 2000, "fix": 2000}


def _bounded(c: dict) -> dict:
    """Clip text fields to the API's contract (app/modules/codeguard/scanner_client.py), since paths
    and action names come from the repository and can be long."""
    return {k: (v[: _FIELD_LIMITS[k] - 1] + "…" if isinstance(v, str) and len(v) > _FIELD_LIMITS[k] else v)
            for k, v in c.items()}


def run(raw: str, repo_id: int, owner_id: int, digest: str, osv_opt_in: bool = False, fetch=safe_request,
        analyse=analyse_isolated) -> dict:
    """Fresh proof first, then the snapshot it was made on; nothing else is fetched without it.
    Only one analysis per process: a second request gets Busy before downloading anything."""
    if not _GATE.acquire(blocking=False):
        raise Busy("code guard busy")
    try:
        return _run(raw, repo_id, owner_id, digest, osv_opt_in, fetch, analyse)
    finally:
        _GATE.release()


def _run(raw, repo_id, owner_id, digest, osv_opt_in, fetch, analyse) -> dict:
    full = parse_repo(raw)
    meta = repo_meta(full, fetch)
    if meta["id"] != repo_id or meta["owner_id"] != owner_id:
        raise PermissionError("repository identity or owner changed")
    sha = head_sha(full, meta["default_branch"], fetch)
    if not proof_present(full, sha, digest, fetch):
        raise PermissionError("ownership proof missing")
    parsed = analyse(fetch_snapshot(full, sha, fetch), sha)
    vulns = None
    if parsed.get("complete") and parsed["deps"] and osv_opt_in:
        try:
            vulns = osv_lookup(parsed["deps"], fetch)
        except (BlockedRequest, ValueError):
            vulns = None
    return report(meta, sha, parsed, vulns, osv_opt_in)
