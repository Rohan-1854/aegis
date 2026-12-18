"""Strict scanner-result contract (threat model: compromised scanner returns crafted results)."""
import re
from pathlib import Path

import pytest

from app.modules.sitescan import schema
from scanner import sitescan
from tests.test_sitescan import _offline_run, fake_result

SRC = (Path(__file__).resolve().parents[1] / "scanner" / "sitescan.py").read_text(encoding="utf-8")


def test_schema_knows_exactly_the_scanner_checks():
    emitted = set(re.findall(r'Check\("([a-z_]+)", "([a-z]+)"', SRC))
    assert emitted == set(schema.CHECK_IDS.items())
    assert schema.EXPOSED_PATHS == tuple(p for p, _, _ in sitescan.PROBES)
    assert schema.CATEGORIES == sitescan.CATEGORIES


@pytest.mark.parametrize("score", range(0, 101))
def test_grade_thresholds_match_scanner(score):
    checks = [sitescan.Check("x", "https", "pass", "high", "t", "d")] * score + \
             [sitescan.Check("y", "https", "fail", "high", "t", "d")] * (100 - score)
    s, g = sitescan.score(checks)
    assert s == score and schema.grade_for(s) == g


@pytest.mark.parametrize("deep", [False, True])
def test_real_scanner_output_passes(monkeypatch, deep):
    out, _ = _offline_run(monkeypatch, deep)
    assert schema.parse(out, "example.org", deep) is not None


def _bad(**change):
    r = fake_result("example.org", True)
    for k, v in change.items():
        if k.startswith("check_"):
            r["checks"][0][k[6:]] = v
        else:
            r[k] = v
    return r


@pytest.mark.parametrize("raw", [
    _bad(extra="x"),                                  # unknown top-level field
    _bad(check_extra="x"),                            # unknown check field
    _bad(check_id="made_up"),                         # unknown check id
    _bad(check_id="exposed:/etc/passwd"),             # unknown exposure path
    _bad(check_category="email"),                     # id/category mismatch
    _bad(check_status="ok"),
    _bad(check_detail="x" * 1001),                    # oversized text
    _bad(check_title=""),
    _bad(score=True),                                 # no bool-for-int coercion
    _bad(score="72"),
    _bad(score=101),
    _bad(grade="A"),                                  # grade inconsistent with score 72
    _bad(categories={**schema.CATEGORIES, "https": "<b>x</b>"}),
    _bad(coverage="passive"),                         # contradicts deep=True
    _bad(checks=[]),
    _bad(checks=fake_result("example.org", True)["checks"] * 2),   # duplicate ids
    _bad(checks=fake_result("example.org", True)["checks"] * 65),  # too many
    None, [], "x",
])
def test_contract_violations_are_refused(raw):
    assert schema.parse(raw, "example.org", True) is None


def test_host_and_mode_must_match_request():
    good = fake_result("example.org", True)
    assert schema.parse(good, "example.org", True) is not None
    assert schema.parse(good, "other.example", True) is None
    assert schema.parse(good, "example.org", False) is None
