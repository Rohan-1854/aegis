"""Code Guard: repository analysis (offline, in-memory fake repo) and API rules."""
import io
import json
import tarfile

import pytest

from app.modules.codeguard import routes as code_routes
from scanner import codeguard
from scanner.netguard import FetchResult, Hop
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, make_user

# Built at runtime so this file never contains a secret-shaped string.
AWS = "AK" + "IA" + "Z7QWERTYUIOPASDF"
GHP = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
DBURL = "postgres://admin:" + "S3cretPassw0rd" + "@db.internal/prod"

WORKFLOW = """name: ci
on:
  pull_request_target:
  issues:
jobs:
  build:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/deploy-action@v2
      - uses: pinned-org/tool@0123456789abcdef0123456789abcdef01234567
      - name: greet
        run: |
          echo "building"
          echo "${{ github.event.issue.title }}"
      - name: safe
        env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
"""

SAFE_WORKFLOW = """name: ci
on: [push]
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo ok
"""


def make_tar(files: dict[str, bytes | str], prefix="repo-abc123/", extra=None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, data in files.items():
            b = data.encode() if isinstance(data, str) else data
            info = tarfile.TarInfo(prefix + path)
            info.size = len(b)
            tar.addfile(info, io.BytesIO(b))
        for info in extra or []:
            tar.addfile(info)
    return buf.getvalue()


LOCK = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"name": "app"},
    "node_modules/lodash": {"version": "4.17.15"},
    "node_modules/left-pad": {"version": "1.3.0"},
    "node_modules/@scope/pkg": {"version": "2.0.0"},
}})

BAD_REPO = {
    "src/config.py": f'AWS_KEY = "{AWS}"\nDB = "{DBURL}"\n',
    "deploy/key.pem": PEM + "\nMIIE...\n",
    "tests/test_auth.py": f'TOKEN = "{GHP}"\n',
    "app/settings.py": 'API_KEY = "example-key-goes-here-123"\npassword = os.environ["PW"]\n',
    "package-lock.json": LOCK,
    "requirements.txt": "Django==3.2.0\nrequests>=2\n",
    ".github/workflows/ci.yml": WORKFLOW,
    ".env": "SECRET=1\n",
    "node_modules/evil/index.js": f'k="{AWS}"',  # vendored: skipped
    "logo.png": b"\x89PNG\r\n\x1a\n\x00\x00binary",
}

VULNS = {
    ("npm", "lodash", "4.17.15"): [
        {"id": "GHSA-p6mc-m468-83gw", "aliases": ["CVE-2020-8203"], "summary": "Prototype pollution in lodash",
         "database_specific": {"severity": "HIGH"},
         "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}]},
        {"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "summary": "Command injection",
         "database_specific": {"severity": "HIGH"},
         "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": [{"events": [{"fixed": "4.17.21"}]}]}]},
    ],
    ("PyPI", "django", "3.2.0"): [{"id": "PYSEC-2021-1", "summary": "SQL injection", "database_specific": {"severity": "MODERATE"}, "affected": []}],
}


def by_id(report):
    return {c["id"]: c for c in report["checks"]}


def test_parse_repo():
    assert codeguard.parse_repo("octocat/Hello-World") == "octocat/Hello-World"
    assert codeguard.parse_repo("https://github.com/octocat/hello.git") == "octocat/hello"
    assert codeguard.parse_repo("github.com/a/b/tree/main/src") == "a/b"
    for bad in ("octocat", "https://gitlab.com/a/b", "a/..", "-bad/x", "a b/c", ""):
        with pytest.raises(ValueError):
            codeguard.parse_repo(bad)


def test_full_analysis_finds_planted_problems():
    seen = []

    def osv(deps):
        seen.extend(deps)
        return VULNS

    r = codeguard.analyse({"full_name": "o/r", "default_branch": "main"}, make_tar(BAD_REPO), osv)
    c = by_id(r)
    titles = " | ".join(x["title"] for x in r["checks"])

    # secrets: found, located, redacted
    assert c["secret:src/config.py:1"]["status"] == "fail" and "AWS access key" in c["secret:src/config.py:1"]["title"]
    assert AWS not in json.dumps(r) and "AKIA…(20 chars)" in c["secret:src/config.py:1"]["detail"]
    assert "Database URL" in c["secret:src/config.py:2"]["title"] and "S3cret" not in json.dumps(r)
    assert c["secret:deploy/key.pem:1"]["severity"] == "high"
    assert c["secret:tests/test_auth.py:1"]["status"] == "warn" and c["secret:tests/test_auth.py:1"]["severity"] == "low"
    assert not any("settings.py" in k for k in c)  # placeholders and env lookups aren't secrets
    assert not any("node_modules" in k for k in c)

    # dependencies
    assert ("npm", "@scope/pkg", "2.0.0", "package-lock.json") in seen and ("PyPI", "django", "3.2.0", "requirements.txt") in seen
    assert not any(d[1] == "requests" for d in seen)  # unpinned requirement not checkable
    lod = c["dep:npm:lodash"]
    assert lod["severity"] == "high" and "2 known vulnerabilities" in lod["title"] and "4.17.21" in lod["fix"]
    assert "CVE-2020-8203" in lod["detail"]
    assert c["dep:PyPI:django"]["severity"] == "medium"

    # workflows
    assert any(k.startswith("wf-inject:.github/workflows/ci.yml:17") for k in c), [k for k in c if k.startswith("wf")]
    assert not any(k.startswith("wf-inject:.github/workflows/ci.yml:20") for k in c)  # env: is the safe pattern
    assert c["wf-prt:.github/workflows/ci.yml"]["status"] == "fail"
    assert "some-org/deploy-action@v2" in c["wf-unpinned"]["detail"] and "pinned-org" not in c["wf-unpinned"]["detail"]
    assert "actions/checkout" not in c["wf-unpinned"]["detail"]
    assert "wf-selfhosted:.github/workflows/ci.yml" in c and "wf-perms" in c

    # housekeeping
    assert c["env-file"]["status"] == "fail" and c["security-md"]["status"] == "warn" and c["updates"]["status"] == "warn"
    assert r["grade"] == "F" and r["packages"] == 4 and r["skipped"] == 1
    assert "Script injection" in titles


def test_clean_repo_scores_well():
    clean = {"README.md": "# hi", "SECURITY.md": "Report to security@example.org", ".github/dependabot.yml": "version: 2",
             "package-lock.json": LOCK, ".github/workflows/ci.yml": SAFE_WORKFLOW, ".env.example": "SECRET=\n"}
    r = codeguard.analyse({"full_name": "o/r"}, make_tar(clean), lambda deps: {})
    assert r["grade"] == "A", [(x["id"], x["status"]) for x in r["checks"]]
    assert by_id(r)["deps"]["title"] == "No known vulnerable dependencies"


def test_osv_outage_is_not_a_pass():
    def down(deps):
        raise codeguard.BlockedRequest("osv down")

    r = codeguard.analyse({"full_name": "o/r"}, make_tar({"package-lock.json": LOCK}), down)
    assert by_id(r)["deps"]["status"] == "info" and "didn't answer" in by_id(r)["deps"]["detail"]


def test_tar_safety():
    link = tarfile.TarInfo("repo-x/evil-link")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    trav = tarfile.TarInfo("repo-x/../../outside.txt")
    trav.size = 0
    files = dict(codeguard.iter_files(make_tar({"a.txt": "x", "big.bin": b"y" * (codeguard.MAX_FILE + 10)}, prefix="repo-x/",
                                               extra=[link, trav])))
    assert files["a.txt"] == b"x" and files["big.bin"] is None and "evil-link" not in files


def test_lockfile_v1_go_cargo_poetry():
    deps = codeguard.parse_dependencies({
        "package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}).encode(),
        "go.mod": b"module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.7.0\n\tgolang.org/x/net v0.0.1 // indirect\n)\nrequire github.com/a/b v1.2.3\n",
        "Cargo.lock": b'[[package]]\nname = "serde"\nversion = "1.0.100"\n',
        "sub/poetry.lock": b'[[package]]\nname = "flask"\nversion = "2.0.0"\n',
    })
    names = {(e, n, v) for e, n, v, _ in deps}
    assert {("npm", "a", "1.0.0"), ("npm", "b", "2.0.0"), ("Go", "github.com/gin-gonic/gin", "v1.7.0"),
            ("Go", "golang.org/x/net", "v0.0.1"), ("Go", "github.com/a/b", "v1.2.3"),
            ("crates.io", "serde", "1.0.100"), ("PyPI", "flask", "2.0.0")} <= names


def res(status=200, body=b""):
    return FetchResult(hops=[Hop("u", status)], final_url="u", status=status, body=body)


def test_fetch_repo_private_and_limits():
    def private(url, **k):
        return res(body=json.dumps({"private": True}).encode())

    with pytest.raises(ValueError, match="private"):
        codeguard.fetch_repo("o/r", fetch=private)
    with pytest.raises(ValueError, match="find"):
        codeguard.fetch_repo("o/r", fetch=lambda url, **k: res(404))
    with pytest.raises(codeguard.BlockedRequest, match="rate limit"):
        codeguard.fetch_repo("o/r", fetch=lambda url, **k: res(403))
    calls = []

    def ok(url, **k):
        calls.append((url, k.get("max_body")))
        return res(body=json.dumps({"full_name": "o/r", "default_branch": "dev/x", "size": 10}).encode()) if "api.github" in url else res(body=b"TAR")

    meta, tar = codeguard.fetch_repo("o/r", fetch=ok)
    assert tar == b"TAR" and calls[1] == ("https://codeload.github.com/o/r/tar.gz/refs/heads/dev/x", codeguard.MAX_TARBALL)


def test_osv_lookup_batches_and_details():
    posts = []

    def fetch(url, method="GET", body=None, **k):
        if url.endswith("querybatch"):
            q = json.loads(body)["queries"]
            posts.append(len(q))
            return res(body=json.dumps({"results": [{"vulns": [{"id": "GHSA-1"}]} if x["package"]["name"] == "lodash" else {} for x in q]}).encode())
        return res(body=json.dumps({"id": "GHSA-1", "summary": "bad"}).encode())

    deps = [("npm", f"p{i}", "1.0.0", "x") for i in range(700)] + [("npm", "lodash", "4.17.15", "x")]
    out = codeguard.osv_lookup(deps, fetch=fetch)
    assert posts == [500, 201] and out == {("npm", "lodash", "4.17.15"): [{"id": "GHSA-1", "summary": "bad"}]}


# ------------------------------------------------------------------ API
def fake(repo, score=55, grade="D", checks=None):
    return {"repo": repo, "branch": "main", "score": score, "grade": grade, "files": 3, "skipped": 0, "packages": 0,
            "scanned_at": "x", "categories": {}, "checks": checks or []}


def test_api_flow_alerts_and_score(client, monkeypatch):
    _, tok = make_user("alice")
    as_user(client, tok)
    results = iter([
        fake("Octo/Repo", 80, "B"),
        fake("Octo/Repo", 40, "F", [{"id": "secret:a.py:1", "category": "secrets", "status": "fail", "severity": "high",
                                      "title": "AWS access key in a.py", "detail": "", "fix": ""}]),
    ])
    calls = []
    monkeypatch.setattr(code_routes, "_scanner", lambda body: calls.append(body) or next(results))

    assert client.post("/api/code", json={"repo": "https://gitlab.com/a/b"}, headers=ORIGIN).status_code == 422
    r = client.post("/api/code", json={"repo": "https://github.com/Octo/Repo"}, headers=ORIGIN).json()
    assert client.post("/api/code", json={"repo": "octo/repo"}, headers=ORIGIN).status_code == 409  # case-insensitive
    assert client.post(f"/api/code/{r['id']}/scan", headers=ORIGIN).json()["grade"] == "B"
    assert calls == [{"repo": "octo/repo"}]
    assert client.post(f"/api/code/{r['id']}/scan", headers=ORIGIN).status_code == 429

    from app.core.db import SessionLocal
    from app.modules.codeguard.models import Repo
    with SessionLocal() as db:
        code_routes.perform_scan(db, db.get(Repo, r["id"]))
    [a] = client.get("/api/alerts").json()
    assert a["kind"] == "code.problem" and "secret found" in a["title"] and a["severity"] == "high"

    part = next(p for p in client.get("/api/score").json()["parts"] if p["id"] == "code")
    assert part["points"] == 12 and "AWS access key" in part["tip"]
    assert client.get(f"/api/code/{r['id']}/report").json()["grade"] == "F"


def test_repos_are_private(client, monkeypatch):
    monkeypatch.setattr(code_routes, "_scanner", lambda body: fake("o/r"))
    _, a = make_user("alice")
    as_user(client, a)
    rid = client.post("/api/code", json={"repo": "o/r"}, headers=ORIGIN).json()["id"]
    _, b = make_user("bob")
    as_user(client, b)
    assert client.get("/api/code").json() == []
    assert client.post(f"/api/code/{rid}/scan", headers=ORIGIN).status_code == 404
    assert client.get(f"/api/code/{rid}/report").status_code == 404
    assert client.delete(f"/api/code/{rid}", headers=ORIGIN).status_code == 404


def test_scanner_unavailable(client):
    _, tok = make_user("alice")
    as_user(client, tok)
    rid = client.post("/api/code", json={"repo": "o/r"}, headers=ORIGIN).json()["id"]
    assert client.post(f"/api/code/{rid}/scan", headers=ORIGIN).status_code == 503
