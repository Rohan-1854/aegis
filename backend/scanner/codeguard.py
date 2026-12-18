"""Code Guard: a security check-up for a public GitHub repository. Runs only in the scanner worker.

Downloads one snapshot of the default branch (size-capped) and reads it in memory; nothing is
written to disk and no repository code is ever executed. Checks:
  * secrets committed to the code (redacted in the report)
  * dependencies with known vulnerabilities (OSV.dev: npm, PyPI, Go, crates.io)
  * GitHub Actions workflows: script injection, pull_request_target misuse, unpinned actions,
    token permissions, self-hosted runners
  * housekeeping: SECURITY.md, Dependabot/Renovate, committed .env files, lockfiles
"""
from __future__ import annotations

import io
import json
import math
import os
import re
import tarfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Callable, Iterable
from urllib.parse import quote, urlsplit

from scanner.netguard import BlockedRequest, safe_request
from scanner.sitescan import Check, score

MAX_TARBALL = 60 * 1024 * 1024      # compressed download
MAX_TOTAL = 300 * 1024 * 1024       # uncompressed bytes we are willing to read
MAX_FILES = 40_000
MAX_FILE = 1024 * 1024              # larger files are skipped for content checks
MAX_PACKAGES = 3000
MAX_VULN_DETAILS = 150
SKIP_DIRS = {"node_modules", "vendor", ".git", "dist", "build", ".next", "__pycache__", ".venv", "venv", "third_party"}

CATEGORIES = {
    "secrets": "Leaked secrets",
    "dependencies": "Vulnerable dependencies",
    "workflows": "GitHub Actions",
    "hygiene": "Security housekeeping",
}

NAME = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
REPO = r"[A-Za-z0-9._-]{1,100}"


def parse_repo(raw: str) -> str:
    """'owner/name' or a github.com URL -> 'owner/name' (case preserved)."""
    s = (raw or "").strip()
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
    if not re.fullmatch(NAME, owner) or not re.fullmatch(REPO, name) or name in (".", ".."):
        raise ValueError("That doesn't look like a GitHub repository.")
    return f"{owner}/{name}"


# ------------------------------------------------------------------ download
def _gh_headers() -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.getenv("AEGIS_GITHUB_TOKEN", "")
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def fetch_repo(full: str, fetch=safe_request) -> tuple[dict, bytes]:
    r = fetch(f"https://api.github.com/repos/{full}", headers=_gh_headers(), max_redirects=0, max_body=200_000, timeout=10)
    if r.status in (301, 404) or (r.status == 200 and json.loads(r.body).get("private")):
        raise ValueError("We couldn't find that repository. It may be private: Code Guard checks public repositories for now.")
    if r.status in (403, 429):
        raise BlockedRequest("github rate limit")
    if r.status != 200:
        raise BlockedRequest(f"github http_{r.status}")
    meta = json.loads(r.body)
    branch = meta.get("default_branch") or "main"
    if meta.get("size", 0) > 2_000_000:  # KB
        raise ValueError("That repository is too large to check (over 2 GB).")
    t = fetch(f"https://codeload.github.com/{full}/tar.gz/refs/heads/{quote(branch, safe='/')}",
              max_redirects=0, max_body=MAX_TARBALL, timeout=30)
    if t.status != 200:
        raise BlockedRequest(f"codeload http_{t.status}")
    return meta, t.body


def iter_files(tar_gz: bytes) -> Iterable[tuple[str, bytes | None]]:
    """Yield (path, content) for regular files. Content is None when skipped (too big or binary).
    Read in memory as a stream: no extraction, so paths can't escape anywhere."""
    total = count = 0
    with tarfile.open(fileobj=io.BytesIO(tar_gz), mode="r|gz") as tar:
        for m in tar:
            if not m.isfile():
                continue
            count += 1
            if count > MAX_FILES:
                break
            path = m.name.split("/", 1)[1] if "/" in m.name else m.name  # drop "<repo>-<sha>/"
            parts = path.split("/")
            if any(p in SKIP_DIRS for p in parts[:-1]):
                continue
            if m.size > MAX_FILE or total + m.size > MAX_TOTAL:
                yield path, None
                continue
            f = tar.extractfile(m)
            data = f.read(MAX_FILE + 1) if f else b""
            total += len(data)
            yield path, (None if b"\x00" in data[:8000] else data)


# ------------------------------------------------------------------ secrets
SECRET_RULES: list[tuple[str, str, re.Pattern]] = [
    ("AWS access key", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", "high", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("Slack token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Stripe live key", "high", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    ("Google API key", "medium", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("OpenAI API key", "high", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}")),
    ("Anthropic API key", "high", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}")),
    ("Telegram bot token", "high", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("Private key", "high", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("Database URL with password", "high", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@\"']{1,64}:[^@\s/\"']{6,}@[^\s\"']+")),
]
GENERIC = re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret|api_?key|access_?token|auth_?token|private_?key))\s*[:=]\s*["']([^"'\s]{12,200})["']""")
PLACEHOLDER = re.compile(r"(?i)(example|sample|dummy|changeme|change_me|placeholder|your[_-]|xxxx|\*\*\*|<|\$\{|\{\{|process\.env|os\.environ|getenv|redacted|test|fake|insert|replace)")
TEXT_EXT = re.compile(r"(?i)\.(min\.js|map|lock|svg|snap)$|(?:^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|go\.sum)$")
TESTISH = re.compile(r"(?i)(?:^|/)(tests?|__tests__|spec|fixtures?|testdata|examples?|docs?)/|[._-](test|spec)\.")


def entropy(s: str) -> float:
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def redact(s: str) -> str:
    return f"{s[:4]}…({len(s)} chars)"


def secret_checks(files: list[tuple[str, bytes]]) -> list[Check]:
    hits: list[tuple[str, str, str, int, str]] = []  # severity, kind, path, line, redacted
    for path, data in files:
        if TEXT_EXT.search(path):
            continue
        text = data.decode("utf-8", "replace")
        test_file = bool(TESTISH.search(path))
        for ln, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000:
                continue
            for kind, sev, rx in SECRET_RULES:
                m = rx.search(line)
                if m:
                    hits.append(("low" if test_file else sev, kind, path, ln, redact(m.group(0))))
            m = GENERIC.search(line)
            if m and not PLACEHOLDER.search(m.group(2)) and entropy(m.group(2)) >= 3.5 and not test_file:
                hits.append(("medium", f"Possible secret in '{m.group(1)}'", path, ln, redact(m.group(2))))
            if len(hits) >= 200:
                break
    if not hits:
        return [Check("secrets", "secrets", "pass", "high", "No leaked secrets found",
                      f"Checked {len(files)} text files for API keys, tokens, private keys and passwords.")]
    out = []
    seen = set()
    for sev, kind, path, ln, red in hits:
        key = (kind, path, ln)
        if key in seen:
            continue
        seen.add(key)
        out.append(Check(f"secret:{path}:{ln}", "secrets", "fail" if sev != "low" else "warn", sev, f"{kind} in {path}",
                         f"Line {ln}: {red}" + (" (in a test or example file, so it may be fake)" if sev == "low" else ""),
                         "Treat it as stolen: revoke or rotate it with the provider now. Then remove it from the code and "
                         "load it from an environment variable or secret store. Deleting the line isn't enough: it stays in git history."))
        if len(out) >= 50:
            break
    return out


# ------------------------------------------------------------------ dependencies
def parse_dependencies(files: dict[str, bytes]) -> list[tuple[str, str, str, str]]:
    """Return (ecosystem, name, version, manifest path)."""
    deps: set[tuple[str, str, str, str]] = set()
    for path, data in files.items():
        base = path.rsplit("/", 1)[-1]
        text = data.decode("utf-8", "replace")
        try:
            if base == "package-lock.json":
                j = json.loads(text)
                for key, info in (j.get("packages") or {}).items():
                    if key.startswith("node_modules/") or "/node_modules/" in key:
                        name = key.rsplit("node_modules/", 1)[1]
                        if isinstance(info, dict) and info.get("version") and not info.get("link"):
                            deps.add(("npm", name, info["version"], path))

                def walk(d: dict):
                    for name, info in (d or {}).items():
                        if isinstance(info, dict) and info.get("version"):
                            deps.add(("npm", name, info["version"], path))
                            walk(info.get("dependencies"))
                if not j.get("packages"):
                    walk(j.get("dependencies"))
            elif re.fullmatch(r"(?i)requirements[\w.-]*\.txt", base):
                for line in text.splitlines():
                    m = re.match(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)", line)
                    if m:
                        deps.add(("PyPI", m[1].lower().replace("_", "-"), m[2], path))
            elif base in ("poetry.lock", "Cargo.lock", "uv.lock"):
                eco = "crates.io" if base == "Cargo.lock" else "PyPI"
                for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
                    deps.add((eco, m[1], m[2], path))
            elif base == "go.mod":
                for m in re.finditer(r"^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]{2,}/[^\s]+)\s+(v[0-9][^\s]*)", text, re.M):
                    deps.add(("Go", m[1], m[2], path))
        except (ValueError, AttributeError):
            continue
    return sorted(deps)[:MAX_PACKAGES]


def _osv_severity(v: dict) -> str:
    s = str((v.get("database_specific") or {}).get("severity", "")).upper()
    return {"CRITICAL": "high", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}.get(s, "medium")


def _fixed_in(v: dict, eco: str, name: str) -> str | None:
    for a in v.get("affected", []):
        pkg = a.get("package") or {}
        if pkg.get("ecosystem") == eco and pkg.get("name", "").lower() == name.lower():
            for r in a.get("ranges", []):
                for e in r.get("events", []):
                    if "fixed" in e:
                        return e["fixed"]
    return None


def osv_lookup(deps: list[tuple[str, str, str, str]], fetch=safe_request) -> dict[tuple[str, str, str], list[dict]]:
    """Map (eco, name, version) -> list of vuln details."""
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
            ids = [x["id"] for x in (res or {}).get("vulns", []) if isinstance(x.get("id"), str)]
            if ids:
                found[key] = ids
    ids = sorted({i for v in found.values() for i in v})[:MAX_VULN_DETAILS]

    def detail(vid: str) -> tuple[str, dict]:
        try:
            r = fetch(f"https://api.osv.dev/v1/vulns/{quote(vid)}", max_redirects=0, max_body=2_000_000, timeout=10)
            return vid, json.loads(r.body) if r.status == 200 else {"id": vid}
        except (BlockedRequest, ValueError):
            return vid, {"id": vid}

    with ThreadPoolExecutor(max_workers=8) as pool:
        details = dict(pool.map(detail, ids))
    return {k: [details.get(i, {"id": i}) for i in v] for k, v in found.items()}


def dependency_checks(deps: list[tuple[str, str, str, str]], vulns: dict | None) -> list[Check]:
    if not deps:
        return [Check("deps", "dependencies", "info", "medium", "No supported lockfiles found",
                      "We read package-lock.json, requirements*.txt (pinned), poetry.lock, uv.lock, Cargo.lock and go.mod.",
                      "Commit a lockfile so everyone installs the exact versions you tested, and so they can be checked.")]
    if vulns is None:
        return [Check("deps", "dependencies", "info", "medium", "Couldn't check dependencies right now",
                      f"Found {len(deps)} packages, but the vulnerability database didn't answer. Try again later.")]
    where = {(e, n, v): p for e, n, v, p in deps}
    out = []
    for (eco, name, ver), vs in sorted(vulns.items(), key=lambda kv: -max(2 if _osv_severity(v) == "high" else 1 for v in kv[1])):
        sev = "high" if any(_osv_severity(v) == "high" for v in vs) else "medium" if any(_osv_severity(v) == "medium" for v in vs) else "low"
        fixes = [f for f in (_fixed_in(v, eco, name) for v in vs) if f]
        ids = ", ".join(sorted({(v.get("aliases") or [v["id"]])[0] if str(v["id"]).startswith("GHSA") else v["id"] for v in vs})[:4])
        summary = next((v.get("summary") for v in vs if v.get("summary")), "")
        out.append(Check(f"dep:{eco}:{name}", "dependencies", "fail" if sev != "low" else "warn", sev,
                         f"{name} {ver} has {len(vs)} known {'vulnerability' if len(vs) == 1 else 'vulnerabilities'}",
                         f"{summary[:180]} ({ids}) · {where.get((eco, name, ver), '')}".strip(),
                         f"Upgrade {name} to {max(fixes, key=_vkey)} or later." if fixes else
                         f"No fixed version yet: check whether you use the affected feature, or replace {name}."))
        if len(out) >= 60:
            break
    if not out:
        out.append(Check("deps", "dependencies", "pass", "high", "No known vulnerable dependencies",
                         f"Checked {len(deps)} packages against the OSV.dev vulnerability database."))
    return out


def _vkey(v: str):
    return [int(x) if x.isdigit() else -1 for x in re.split(r"[.\-+]", v.lstrip("v"))[:4]]


# ------------------------------------------------------------------ GitHub Actions
UNTRUSTED = re.compile(r"\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|"
                       r"comment\.body|review\.body|review_comment\.body|pages\.[^}]*page_name|commits\.[^}]*\.(?:message|author\.(?:email|name))|"
                       r"head_commit\.(?:message|author\.(?:email|name))|discussion\.(?:title|body))|head_ref)\s*\}\}")
USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^@\s'\"]+)@([^\s'\"#]+)")


def workflow_checks(files: dict[str, bytes], private: bool = False) -> list[Check]:
    wfs = {p: d.decode("utf-8", "replace") for p, d in files.items()
           if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", p)}
    if not wfs:
        return [Check("workflows", "workflows", "info", "low", "No GitHub Actions workflows", "Nothing to check.")]
    out: list[Check] = []
    unpinned: list[str] = []
    no_perms: list[str] = []
    for path, text in wfs.items():
        lines = text.splitlines()
        name = path.rsplit("/", 1)[-1]
        run_indent: int | None = None
        for ln, line in enumerate(lines, 1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if run_indent is not None and stripped and indent <= run_indent:
                run_indent = None
            m = re.match(r"^(\s*-?\s*)run:\s*(.*)$", line)
            if m:
                run_indent = len(m.group(1))  # column of the "run:" key; the script is everything indented deeper
                in_run = True
            else:
                in_run = run_indent is not None
            if in_run and UNTRUSTED.search(line):
                out.append(Check(f"wf-inject:{path}:{ln}", "workflows", "fail", "high", f"Script injection risk in {name}",
                                 f"Line {ln} puts text that anyone can write (an issue title, PR body, branch name…) straight "
                                 "into a shell script. An attacker can run commands with your workflow's token and secrets.",
                                 "Pass it through an environment variable instead: env: TITLE: ${{ github.event.issue.title }} "
                                 "and use \"$TITLE\" in the script."))
            u = USES.match(line)
            if u and not u.group(1).startswith(("./", "docker://")):
                owner = u.group(1).split("/")[0].lower()
                if not re.fullmatch(r"[0-9a-f]{40}", u.group(2)) and owner not in ("actions", "github"):
                    unpinned.append(f"{u.group(1)}@{u.group(2)} ({name})")
            if re.match(r"^\s*runs-on:\s*\[?\s*['\"]?self-hosted", line) and not private:
                out.append(Check(f"wf-selfhosted:{path}", "workflows", "warn", "medium", f"Self-hosted runner in a public repo ({name})",
                                 "Pull requests from strangers may be able to run code on your own machine.",
                                 "Use GitHub-hosted runners for public repos, or require approval for all outside contributors."))
        if re.search(r"(?m)^\s*pull_request_target\s*:|^on:\s*\[?[^\n]*pull_request_target", text) and \
                re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)", text):
            out.append(Check(f"wf-prt:{path}", "workflows", "fail", "high", f"Untrusted code runs with secrets ({name})",
                             "This workflow uses pull_request_target and checks out the pull request's code. Anyone who opens "
                             "a pull request can run code with access to your secrets and a write token.",
                             "Use the pull_request trigger for building/testing PR code, or never check out the PR head in pull_request_target."))
        if re.search(r"(?m)^permissions:\s*write-all", text):
            out.append(Check(f"wf-writeall:{path}", "workflows", "fail", "medium", f"Workflow token can write everything ({name})",
                             "permissions: write-all gives every step full write access to the repository.",
                             "Grant only what's needed, e.g. permissions: contents: read"))
        elif not re.search(r"(?m)^\s*permissions:", text):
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
def hygiene_checks(paths: list[str], meta: dict, has_deps: bool) -> list[Check]:
    low = {p.lower() for p in paths}
    out = []
    envs = [p for p in paths if re.search(r"(?:^|/)\.env(?:\.(?:local|production|prod|dev|development))?$", p)]
    if envs:
        out.append(Check("env-file", "hygiene", "fail", "high", "Environment file committed",
                         f"{', '.join(envs[:3])}. These usually hold passwords and keys.",
                         "Rotate anything in it, delete it from the repo, and add .env to .gitignore (commit a .env.example instead)."))
    if any(p in low for p in ("security.md", ".github/security.md", "docs/security.md")):
        out.append(Check("security-md", "hygiene", "pass", "low", "Security policy published", "SECURITY.md tells people how to report problems."))
    else:
        out.append(Check("security-md", "hygiene", "warn", "low", "No security policy",
                         "Without SECURITY.md, people who find a vulnerability don't know how to tell you privately.",
                         "Add SECURITY.md with a contact address, and turn on private vulnerability reporting in the repo settings."))
    if any(p in low for p in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json", ".renovaterc", ".renovaterc.json")):
        out.append(Check("updates", "hygiene", "pass", "medium", "Automatic dependency updates are on", "Dependabot or Renovate is configured."))
    elif has_deps:
        out.append(Check("updates", "hygiene", "warn", "medium", "No automatic dependency updates",
                         "Security fixes in your dependencies won't reach you unless someone updates them by hand.",
                         "Add .github/dependabot.yml (GitHub's free tool) to get pull requests for updates."))
    if meta.get("archived"):
        out.append(Check("archived", "hygiene", "info", "low", "Repository is archived", "It no longer receives updates."))
    return out


# ------------------------------------------------------------------ run
def analyse(meta: dict, tar_gz: bytes, osv: Callable[[list], dict] | None) -> dict:
    texts: dict[str, bytes] = {}
    paths: list[str] = []
    skipped = 0
    for path, data in iter_files(tar_gz):
        paths.append(path)
        if data is None:
            skipped += 1
        else:
            texts[path] = data
    deps = parse_dependencies({p: d for p, d in texts.items()
                               if re.search(r"(?:^|/)(package-lock\.json|requirements[\w.-]*\.txt|poetry\.lock|uv\.lock|Cargo\.lock|go\.mod)$", p, re.I)})
    vulns = None
    if deps and osv:
        try:
            vulns = osv(deps)
        except (BlockedRequest, ValueError):
            vulns = None
    checks = (secret_checks(list(texts.items())) + dependency_checks(deps, vulns)
              + workflow_checks(texts, bool(meta.get("private"))) + hygiene_checks(paths, meta, bool(deps)))
    s, grade = score(checks)
    return {
        "repo": meta.get("full_name"), "branch": meta.get("default_branch"), "score": s, "grade": grade,
        "files": len(paths), "skipped": skipped, "packages": len(deps),
        "scanned_at": datetime.now(timezone.utc).isoformat(), "categories": CATEGORIES,
        "checks": [asdict(c) for c in checks],
    }


def run(raw: str) -> dict:
    full = parse_repo(raw)
    meta, tar_gz = fetch_repo(full)
    return analyse(meta, tar_gz, osv_lookup)
