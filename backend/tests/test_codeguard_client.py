"""Code Guard scanner client: outcome mapping and response-contract checks (chat.md #97-#102).
The scanner is replaced by httpx.MockTransport; nothing leaves the process."""
import hashlib
import json

import httpx
import pytest

from app.core.config import get_settings
from app.modules.codeguard import scanner_client as sc

DIGEST = hashlib.sha256(b"t" * 32).hexdigest()
SHA = "0123456789abcdef0123456789abcdef01234567"
VERIFIED = {"verified": True, "sha": SHA, "full_name": "octo/demo", "repo_id": 4242, "owner_id": 77}
CHECK = {"id": "secrets", "category": "secrets", "status": "pass", "severity": "high",
         "title": "No leaked secrets found", "detail": "Checked 3 text files.", "fix": None}
COMPLETE = {"repo": "octo/demo", "repo_id": 4242, "commit": SHA, "complete": True, "score": 95, "grade": "A",
            "checks": [CHECK], "scanned_at": "2026-12-19T00:00:00+00:00", "categories": {"secrets": "Leaked secrets"},
            "files": 3, "skipped": 0, "packages": 1}


@pytest.fixture(autouse=True)
def dev_scanner(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "env", "development")
    monkeypatch.setattr(s, "scanner_url", "http://scanner.test")
    monkeypatch.setattr(s, "scanner_token", "test-token")


def transport(status=200, body=None, seen=None):
    def handler(request):
        if seen is not None:
            seen.append((request.url.path, json.loads(request.content)))
        return httpx.Response(status, json=body if body is not None else {})
    return httpx.MockTransport(handler)


def test_first_verify_sends_no_repo_id_and_only_the_digest():
    seen = []
    out = sc.verify("octo/demo", DIGEST, transport=transport(body=VERIFIED, seen=seen))
    assert out == VERIFIED
    assert seen == [("/codeguard-verify", {"repo": "octo/demo", "challenge_digest": DIGEST})]


def test_raw_challenge_is_refused_before_sending():
    seen = []
    with pytest.raises(ValueError):
        sc.verify("octo/demo", "t" * 32, transport=transport(body=VERIFIED, seen=seen))
    assert seen == []


@pytest.mark.parametrize("status,error", [(403, sc.ProofLost), (429, sc.Busy), (422, sc.InvalidRepo),
                                          (503, sc.Unavailable), (500, sc.Unavailable), (302, sc.Unavailable)])
def test_status_mapping(status, error):
    with pytest.raises(error):
        sc.scan("octo/demo", 4242, 77, DIGEST, transport=transport(status, {"detail": "x"}))


def test_transport_failure_is_unavailable():
    def boom(request):
        raise httpx.ConnectError("down")
    with pytest.raises(sc.Unavailable):
        sc.verify("octo/demo", DIGEST, transport=httpx.MockTransport(boom))


@pytest.mark.parametrize("bad", [
    {**VERIFIED, "repo_id": 999},                       # a different repository than the stored one
    {**VERIFIED, "sha": "nothex"},
    {**VERIFIED, "verified": "yes"},
    {**VERIFIED, "extra": 1},
    {**VERIFIED, "verified": False},                    # not verified must carry no sha
])
def test_verify_answers_out_of_contract_are_unavailable(bad):
    with pytest.raises(sc.Unavailable):
        sc.verify("octo/demo", DIGEST, repo_id=4242, transport=transport(body=bad))


def test_scan_complete_result_is_accepted_and_bound_to_the_repo():
    seen = []
    out = sc.scan("octo/demo", 4242, 77, DIGEST, osv_opt_in=True, transport=transport(body=COMPLETE, seen=seen))
    assert out["grade"] == "A"
    assert seen[0][1] == {"repo": "octo/demo", "repo_id": 4242, "owner_id": 77, "challenge_digest": DIGEST,
                          "osv_opt_in": True}


@pytest.mark.parametrize("bad", [
    {**COMPLETE, "repo_id": 1},                         # result for another repository
    {**COMPLETE, "commit": "main"},
    {**COMPLETE, "score": 101},
    {**COMPLETE, "grade": "Z"},
    {**COMPLETE, "checks": [{**CHECK, "status": "ok"}]},
    {**COMPLETE, "checks": [{**CHECK, "detail": "x" * 5000}]},
    {**COMPLETE, "checks": [{**CHECK, "unexpected": 1}]},
    {**COMPLETE, "checks": [CHECK] * 201},
    {**COMPLETE, "complete": False},                    # partial must have no score/grade/checks
])
def test_scan_answers_out_of_contract_are_unavailable(bad):
    with pytest.raises(sc.Unavailable):
        sc.scan("octo/demo", 4242, 77, DIGEST, transport=transport(body=bad))


def test_partial_scan_is_accepted_without_grade():
    partial = {k: v for k, v in COMPLETE.items() if k not in ("files", "skipped", "packages")}
    partial.update(complete=False, reason="time limit", score=None, grade=None, checks=[])
    assert sc.scan("octo/demo", 4242, 77, DIGEST, transport=transport(body=partial))["complete"] is False


def test_real_scanner_output_passes_the_client_contract():
    """End to end: scanner.codeguard output (with long repository-controlled paths and many
    unpinned actions) read back by this client."""
    from scanner import codeguard as cg
    from tests.test_codeguard_scanner import DIGEST as SDIGEST, OWNER_ID, REPO_ID, FakeGitHub, inline

    long_dir = "d" * 250
    wf = b"on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n" + b"".join(
        b"      - uses: someone-with-a-long-name/action-" + str(i).encode() + b"@v1\n" for i in range(40))
    files = {f"{long_dir}/{i}/config.py": b'KEY = "AKIA' + b"QWERTYUIOPASDFGH" + b'"\n' for i in range(3)}
    files[".github/workflows/ci.yml"] = wf
    gh = FakeGitHub(files=files)
    result = cg.run("octo/demo", REPO_ID, OWNER_ID, SDIGEST, fetch=gh, analyse=inline)

    def handler(request):
        return httpx.Response(200, json=json.loads(json.dumps(result)))
    out = sc.scan("octo/demo", REPO_ID, OWNER_ID, SDIGEST, transport=httpx.MockTransport(handler))
    assert out["complete"] is True and any(c["id"] == "wf-unpinned" for c in out["checks"])


# ------------------------------------------------------------------ bounded read and exact schema (chat.md #108)
def test_oversized_response_is_unavailable_without_decoding(monkeypatch):
    monkeypatch.setattr(sc, "MAX_REPLY", 1000)
    big = json.dumps({**COMPLETE, "checks": [CHECK] * 20}).encode()
    assert len(big) > 1000

    def handler(request):
        return httpx.Response(200, content=big, headers={"content-type": "application/json"})
    with pytest.raises(sc.Unavailable, match="too large"):
        sc.scan("octo/demo", 4242, 77, DIGEST, transport=httpx.MockTransport(handler))


def test_encoded_response_is_refused():
    def handler(request):
        return httpx.Response(200, content=b"x", headers={"content-encoding": "gzip"})
    with pytest.raises(sc.Unavailable, match="encoded"):
        sc.verify("octo/demo", DIGEST, transport=httpx.MockTransport(handler))


def test_deeply_nested_json_is_unavailable():
    def handler(request):
        return httpx.Response(200, content=b"[" * 100_000 + b"]" * 100_000)
    with pytest.raises(sc.Unavailable):
        sc.verify("octo/demo", DIGEST, transport=httpx.MockTransport(handler))


PARTIAL = {"repo": "octo/demo", "repo_id": 4242, "commit": SHA, "scanned_at": "2026-12-19T00:00:00+00:00",
           "categories": {"secrets": "Leaked secrets"}, "complete": False, "reason": "time limit",
           "score": None, "grade": None, "checks": []}
FULL = {**COMPLETE, "categories": {"secrets": "Leaked secrets"}, "files": 3, "skipped": 0, "packages": 1}


@pytest.mark.parametrize("bad", [
    {**FULL, "unexpected": 1},
    {**PARTIAL, "unexpected": 1},
    {**PARTIAL, "files": 3},                            # complete-only key on a partial result
    {k: v for k, v in FULL.items() if k != "files"},
    {**FULL, "files": -1},
    {**FULL, "categories": {}},
    {**FULL, "categories": {"x": 1}},
    {**FULL, "repo": "r" * 201},
    {**PARTIAL, "reason": None},
])
def test_unknown_or_missing_top_level_keys_are_unavailable(bad):
    with pytest.raises(sc.Unavailable):
        sc.scan("octo/demo", 4242, 77, DIGEST, transport=transport(body=bad))


def test_exact_complete_and_partial_shapes_are_accepted():
    assert sc.scan("octo/demo", 4242, 77, DIGEST, transport=transport(body=FULL))["complete"] is True
    assert sc.scan("octo/demo", 4242, 77, DIGEST, transport=transport(body=PARTIAL))["complete"] is False


def test_largest_legal_report_fits_the_byte_cap():
    worst = "\x01"  # control characters are escaped as \u0001: 6 bytes each, the most per character
    check = {k: worst * n for k, n in sc._CHECK_FIELDS.items()}
    report = {**FULL, "repo": worst * 200, "scanned_at": worst * 64, "checks": [check] * sc.MAX_CHECKS,
              "categories": {worst * 32: worst * 100 for _ in range(1)}}
    assert len(json.dumps(report, ensure_ascii=False).encode()) < sc.MAX_REPLY


def test_error_statuses_are_mapped_without_reading_the_body(monkeypatch):
    monkeypatch.setattr(sc, "MAX_REPLY", 10)
    for status, error in ((403, sc.ProofLost), (429, sc.Busy), (422, sc.InvalidRepo)):
        def handler(request, status=status):
            return httpx.Response(status, content=b"x" * 1000)
        with pytest.raises(error):
            sc.verify("octo/demo", DIGEST, transport=httpx.MockTransport(handler))
