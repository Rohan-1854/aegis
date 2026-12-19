"""Code Guard scanner side against the Topic 4 merge conditions (chat.md #10 R1-R7).
Synthetic data only: GitHub and OSV are replaced by a recording fake; nothing touches the network."""
import gzip
import io
import json
import tarfile
import time

import pytest

from scanner import codeguard as cg
from scanner.netguard import FetchResult

SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER = "fedcba9876543210fedcba9876543210fedcba98"
TOKEN = "t" * 32
REPO_ID = 4242
OWNER_ID = 77
AWS = "AKIA" + "QWERTYUIOPASDFGH"  # synthetic, pattern-shaped only


def tarball(files: dict[str, bytes], sha: str = SHA, top: str | None = None) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        root = top or f"octo-demo-{sha[:7]}"
        for path, data in files.items():
            info = tarfile.TarInfo(f"{root}/{path}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue())


class FakeGitHub:
    def __init__(self, *, repo_id=REPO_ID, owner_id=OWNER_ID, private=False, proof=f"aegis-verify={TOKEN}\n", files=None, tar=None,
                 redirect="https://codeload.github.com/octo/demo/legacy.tar.gz/x"):
        self.repo_id, self.owner_id, self.private, self.proof = repo_id, owner_id, private, proof
        self.tar = tar if tar is not None else tarball(files or {"README.md": b"hi"})
        self.redirect = redirect
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url, method="GET", **kw):
        self.calls.append((url, kw))
        if url == "https://api.github.com/repos/octo/demo":
            return FetchResult(status=200, body=json.dumps({
                "id": self.repo_id, "full_name": "octo/demo", "default_branch": "main", "private": self.private,
                "archived": False, "size": 10, "owner": {"id": self.owner_id, "login": "octo"}}).encode())
        if url == "https://api.github.com/repos/octo/demo/commits/heads/main":
            return FetchResult(status=200, body=SHA.encode())
        if url.startswith("https://api.github.com/repos/octo/demo/contents/"):
            return FetchResult(status=200, body=self.proof.encode()) if self.proof else FetchResult(status=404)
        if url.startswith("https://api.github.com/repos/octo/demo/tarball/"):
            assert kw["follow_if"](self.redirect), "fake redirect refused by follow_if"
            return FetchResult(status=200, body=self.tar)
        if url.startswith("https://api.osv.dev/"):
            return FetchResult(status=200, body=json.dumps({"results": [{}]}).encode())
        raise AssertionError(f"unexpected fetch {url}")

    def urls(self):
        return [u for u, _ in self.calls]


def inline(tar_gz, sha):  # same contract as analyse_isolated, without the process (fast tests)
    try:
        return {"complete": True, **cg.parse_snapshot(tar_gz, sha)}
    except cg.Partial as e:
        return {"complete": False, "reason": str(e)}


# ------------------------------------------------------------------ R1
def test_no_source_is_read_without_the_proof():
    gh = FakeGitHub(proof="")
    with pytest.raises(PermissionError):
        cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=gh, analyse=inline)
    assert not any("/tarball/" in u for u in gh.urls())


def test_wrong_token_in_proof_file_is_not_proof():
    gh = FakeGitHub(proof="aegis-verify=" + "x" * 32)
    assert cg.verify("octo/demo", REPO_ID, TOKEN, fetch=gh)["verified"] is False


def test_repository_identity_is_the_immutable_id_not_the_name():
    gh = FakeGitHub(repo_id=999)  # same name, different repository (renamed or recreated)
    assert cg.verify("octo/demo", REPO_ID, TOKEN, fetch=gh)["verified"] is False
    with pytest.raises(PermissionError):
        cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=gh, analyse=inline)
    assert not any("/contents/" in u or "/tarball/" in u for u in gh.urls())


def test_proof_and_snapshot_are_bound_to_one_commit():
    gh = FakeGitHub()
    out = cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=gh, analyse=inline)
    assert out["commit"] == SHA and out["repo_id"] == REPO_ID
    assert f"contents/.well-known/aegis-verify.txt?ref={SHA}" in " ".join(gh.urls())
    assert any(u.endswith(f"/tarball/{SHA}") for u in gh.urls())


def test_archive_of_another_commit_is_refused():
    gh = FakeGitHub(tar=tarball({"a.txt": b"x"}, sha=OTHER))
    out = cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=gh, analyse=inline)
    assert out["complete"] is False and out["grade"] is None


def test_private_repository_is_refused():
    with pytest.raises(ValueError):
        cg.verify("octo/demo", REPO_ID, TOKEN, fetch=FakeGitHub(private=True))


def test_tarball_redirect_only_to_codeload():
    gh = FakeGitHub()
    cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=gh, analyse=inline)
    follow_if = next(kw["follow_if"] for u, kw in gh.calls if "/tarball/" in u)
    assert next(kw["max_redirects"] for u, kw in gh.calls if "/tarball/" in u) == 1
    assert follow_if("https://codeload.github.com/octo/demo/x")
    for bad in ("http://codeload.github.com/x", "https://codeload.github.com.evil.test/x",
                "https://evil.test/x", "https://codeload.github.com:8443/x"):
        assert not follow_if(bad), bad


# ------------------------------------------------------------------ R2-R5
def test_expanded_bytes_are_counted_including_skipped_content(monkeypatch):
    monkeypatch.setattr(cg, "MAX_EXPANDED", 256 * 1024)
    # 1 MiB of zeros inside a skipped folder: compresses to ~1 KiB, never read as a file
    tar = tarball({"node_modules/big.bin": b"\0" * (1024 * 1024)})
    assert len(tar) < 16 * 1024
    out = inline(tar, SHA)
    assert out == {"complete": False, "reason": "expanded size cap"}


def test_member_headers_count_toward_the_caps(monkeypatch):
    monkeypatch.setattr(cg, "MAX_MEMBERS", 100)
    out = inline(tarball({f"d/{i}.txt": b"" for i in range(150)}), SHA)
    assert out == {"complete": False, "reason": "member cap"}


def test_corrupt_archive_is_partial():
    assert inline(b"\x1f\x8b" + b"not gzip" * 10, SHA)["complete"] is False


def test_partial_result_has_no_grade_score_or_checks():
    meta = {"full_name": "octo/demo", "id": REPO_ID, "archived": False}
    out = cg.report(meta, SHA, {"complete": False, "reason": "time limit"}, None, False)
    assert out["score"] is None and out["grade"] is None and out["checks"] == [] and out["complete"] is False


def _sleeper(tar_gz, sha, conn):
    time.sleep(60)


def test_parent_kills_parser_at_deadline():
    t = time.monotonic()
    out = cg.analyse_isolated(b"", SHA, deadline=1.0, target=_sleeper)
    assert out == {"complete": False, "reason": "time limit"}
    assert time.monotonic() - t < 15  # spawn start-up plus the 1 s deadline plus join


def test_isolated_parse_returns_complete_result():
    out = cg.analyse_isolated(tarball({"README.md": b"hello"}), SHA, deadline=60)
    assert out["complete"] is True and out["paths"] == ["README.md"]


# ------------------------------------------------------------------ R6
def test_secret_report_has_no_value_prefix_or_length():
    out = cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=FakeGitHub(files={"app/config.py": f'KEY = "{AWS}"\n'.encode()}),
                 analyse=inline)
    secret = [c for c in out["checks"] if c["category"] == "secrets"]
    assert secret and secret[0]["status"] == "fail"
    text = json.dumps(out)
    assert AWS[:4] not in text and AWS[4:8] not in text and str(len(AWS)) + " chars" not in text


def test_generic_secret_report_omits_the_variable_value():
    value = "Zq8#vL2!pR7@xT4$"
    out = cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=FakeGitHub(files={"app/s.py": f'db_password = "{value}"\n'.encode()}),
                 analyse=inline)
    assert any(c["category"] == "secrets" and c["status"] == "fail" for c in out["checks"])
    assert value[:4] not in json.dumps(out)


# ------------------------------------------------------------------ R7
def test_no_github_token_is_ever_sent(monkeypatch):
    monkeypatch.setenv("AEGIS_GITHUB_TOKEN", "ghp_" + "a" * 36)
    gh = FakeGitHub()
    cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=gh, analyse=inline)
    for _, kw in gh.calls:
        assert "Authorization" not in (kw.get("headers") or {})


def test_dependencies_go_to_osv_only_on_opt_in():
    files = {"requirements.txt": b"requests==2.0.0\n"}
    gh = FakeGitHub(files=files)
    out = cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=gh, analyse=inline)
    assert not any("osv.dev" in u for u in gh.urls())
    assert any(c["id"] == "deps" and c["title"] == "Dependencies not checked" for c in out["checks"])
    gh = FakeGitHub(files=files)
    cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, osv_opt_in=True, fetch=gh, analyse=inline)
    assert any("osv.dev" in u for u in gh.urls())


# ------------------------------------------------------------------ checks still work
def test_workflow_injection_and_unpinned_action():
    wf = (b"on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
          b"      - uses: someone/action@v1\n      - run: echo ${{ github.event.issue.title }}\n")
    out = cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=FakeGitHub(files={".github/workflows/x.yml": wf}), analyse=inline)
    ids = {c["id"].split(":")[0] for c in out["checks"]}
    assert {"wf-inject", "wf-unpinned", "wf-perms"} <= ids
    assert out["complete"] is True and out["grade"] in "ABCDF"


def test_change_of_owner_needs_a_new_proof():
    gh = FakeGitHub(owner_id=78)  # e.g. transferred to another account; proof file still present
    assert cg.verify("octo/demo", REPO_ID, TOKEN, fetch=gh)["owner_id"] == 78
    gh = FakeGitHub(owner_id=78)
    with pytest.raises(PermissionError):
        cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=gh, analyse=inline)
    assert not any("/contents/" in u or "/tarball/" in u for u in gh.urls())


def test_verify_reports_owner_id_for_the_api_to_store():
    out = cg.verify("octo/demo", REPO_ID, TOKEN, fetch=FakeGitHub())
    assert out == {"verified": True, "sha": SHA, "full_name": "octo/demo", "owner_id": OWNER_ID}


@pytest.mark.parametrize("status", [403, 429, 500, 503])
def test_github_outage_is_try_later_never_no_proof(status):
    def down(url, method="GET", **kw):
        return FetchResult(status=status)
    with pytest.raises(cg.BlockedRequest):  # scanner endpoint maps this to 503 "unavailable"
        cg.verify("octo/demo", REPO_ID, TOKEN, fetch=down)


def test_commit_lookup_outage_is_try_later_and_reads_no_proof():
    gh = FakeGitHub()
    real = gh.__call__

    def flaky(url, method="GET", **kw):
        if "/commits/" in url:
            gh.calls.append((url, kw))
            return FetchResult(status=502)
        return real(url, method, **kw)
    with pytest.raises(cg.BlockedRequest):
        cg.run("octo/demo", REPO_ID, OWNER_ID, TOKEN, fetch=flaky, analyse=inline)
    assert not any("/contents/" in u or "/tarball/" in u for u in gh.urls())


def test_scanner_endpoint_maps_outage_to_503(monkeypatch):
    from fastapi.testclient import TestClient
    from scanner import main

    def outage(*a, **k):
        raise cg.BlockedRequest("github http_503")
    monkeypatch.setattr(main.codeguard, "verify", outage)
    monkeypatch.setattr(main, "TOKEN", "test-scanner-token")
    r = TestClient(main.app).post("/codeguard-verify", headers={"X-Scanner-Token": "test-scanner-token"},
                                  json={"repo": "octo/demo", "repo_id": REPO_ID, "token": TOKEN})
    assert r.status_code == 503
    r = TestClient(main.app).post("/codeguard-verify", headers={"X-Scanner-Token": "test-scanner-token"},
                                  json={"repo": "octo/demo", "repo_id": REPO_ID, "token": TOKEN, "extra": 1})
    assert r.status_code == 422  # unknown fields rejected
