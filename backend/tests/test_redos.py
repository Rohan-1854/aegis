"""ReDoS regression test: every Scam Check case must finish within a budget, enforced by
the parent process, which kills a stalled child (Topic 2 H in chat.md).

Budgets come from measurement, not guesses: see PER_CASE_BUDGET. Set AEGIS_REDOS_REPORT=1
to print every timing.
"""
import multiprocessing as mp
import os
import queue
import time

import pytest

from tests import redos_cases

# Measured 2026-12-18 on the dev machine (Windows, Python 3.14.2) at the 100,000-byte cap:
# before the fixes, email_html:lt took 8.04 s (quadratic tag-strip regex), email_html:lt_a 2.81 s,
# and paste:www 1.01 s (linear, but brands x labels work in impersonated_brand); after them the
# slowest case is 0.23 s. 2 s leaves headroom for slower CI runners; recalibrate from CI timings.
PER_CASE_BUDGET = 2.0
TOTAL_DEADLINE = 180.0  # hard cap for the whole child process (CI time limit)


def test_scamcheck_engine_has_no_slow_patterns():
    names = sorted({**redos_cases.cases(), **redos_cases.scanner_cases()})
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    child = ctx.Process(target=redos_cases.run, args=(names, q), daemon=True)
    child.start()
    deadline = time.monotonic() + TOTAL_DEADLINE
    started, timings = None, {}
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                pytest.fail(f"ReDoS harness passed its {TOTAL_DEADLINE}s deadline; stalled in case {started!r}")
            try:
                kind, name, secs = q.get(timeout=min(left, PER_CASE_BUDGET * 5))
            except queue.Empty:
                pytest.fail(f"case {started!r} still running after {PER_CASE_BUDGET * 5}s (budget {PER_CASE_BUDGET}s)")
            if kind == "start":
                started = name
            elif kind == "done":
                timings[name] = secs
            else:
                break
    finally:
        if child.is_alive():
            child.kill()
        child.join(5)
    if os.getenv("AEGIS_REDOS_REPORT"):
        for name, secs in sorted(timings.items(), key=lambda kv: -kv[1]):
            print(f"{secs:8.3f}s  {name}")
    assert set(timings) == set(names)
    slow = {n: round(s, 3) for n, s in timings.items() if s > PER_CASE_BUDGET}
    assert not slow, f"slow cases (budget {PER_CASE_BUDGET}s): {slow}"


def test_html_tag_strip_still_strips_tags():
    from app.modules.scamcheck.engine import analyse_email

    raw = redos_cases.EMAIL_HEAD + '<p><b>Verify</b> your <a href="http://login.example.net/x">account</a> now<>'
    _, body = analyse_email(raw)
    assert "Verify" in body and "account" in body and "<b>" not in body and "<p>" not in body
    assert "http://login.example.net/x" in body  # hrefs are still kept for URL checks


@pytest.mark.parametrize("html, kept, gone", [
    ("Pay <> now", ["Pay", "now"], ["<>"]),                         # empty brackets: now stripped (old pattern kept them)
    ("<a<b>Verify account", ["<a", "Verify account"], ["<b>"]),     # "<" inside a tag: only the innermost tag goes
    ("<<p>>Verify", ["<", ">", "Verify"], ["<p>"]),                 # doubled brackets: the stray ones stay as text
    ('Click <a href="x" here', ['<a href="x" here'], []),          # never closed: left as text, nothing lost
    ("2 > 1 and 1 < 2", ["2 > 1 and 1 < 2"], []),                   # comparison signs are not tags
])
def test_html_tag_strip_malformed_markup(html, kept, gone):
    from app.modules.scamcheck.engine import analyse_email

    _, body = analyse_email(redos_cases.EMAIL_HEAD + html)
    for k in kept:
        assert k in body
    for g in gone:
        assert g not in body


def test_txt_strings_matches_old_regex():
    """The linear TXT parser gives exactly what the quadratic regex it replaced gave.

    Scope: every newline-free string up to 8 characters over {a, ", backslash, space}. Strings with
    raw newlines are not covered (the old regex's "." skipped them; DNS presentation format escapes them).
    """
    import itertools
    import re

    from scanner.sitescan import txt_strings

    old = re.compile(r'"((?:[^"\\]|\\.)*)"')
    for length in range(9):
        for chars in itertools.product('a"\\ ', repeat=length):
            v = "".join(chars)
            assert txt_strings(v) == "".join(old.findall(v)), v
    assert txt_strings('"v=spf1 " "-all"') == "v=spf1 -all"


def test_unclosed_txt_quote_is_linear():
    """Offline regression for the malformed DoH value found by the harness (no live requests).

    Local evidence only: the old regex took 9.4 s here; whether a resolver ever sends this is UNVERIFIED.
    """
    import json
    import time

    from scanner import sitescan
    from scanner.netguard import FetchResult

    data = '"\\' * 16_000  # an opening quote never closed, 32 KB
    body = json.dumps({"Answer": [{"type": 16, "data": data}]}).encode()
    t = time.perf_counter()
    out = sitescan.doh("example.org", "TXT", fetch=lambda url, **k: FetchResult(status=200, body=body))
    assert time.perf_counter() - t < PER_CASE_BUDGET
    assert out == [data.strip('"')]  # no complete string: falls back to the raw value, as before
