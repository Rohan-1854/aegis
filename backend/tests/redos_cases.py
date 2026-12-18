"""ReDoS regression cases for the Scam Check engine (agreed in chat.md, Topic 2 H).

Synthetic inputs only. Each case pumps one repeated fragment up to the API's input cap
(`scamcheck_max_input`) and ends in a character that makes the match fail, which is where
backtracking regexes blow up. Cases run in a child process (see test_redos.py) because
Python's `re` cannot be interrupted from the thread that runs it.
"""
from __future__ import annotations

import time

from app.core.config import get_settings

CAP = get_settings().scamcheck_max_input

# Fragments chosen from what the patterns' quantifiers accept (labels, dots, hyphens, tags,
# whitespace, scheme prefixes, keywords) without the terminator they wait for.
PUMPS = {
    "lt": "<", "lt_a": "<a ", "word": "a", "dot_label": "a.", "hyphen_label": "a-", "dots": ".",
    "spaces": " ", "tabs_nl": "\t\n", "digits": "1", "unicode_label": "\u00e9", "unicode_dot": "\u00e9.",
    "www": "www.", "scheme": "http://", "hxxp": "hxxp://", "brackets": "[.]", "upi": "upi://pay?",
    "account": "account ", "href": "href=", "at": "a@", "pay": "pay ", "parcel": "parcel ",
}
END = "\x00!"
EMAIL_HEAD = ("From: Bank <alerts@example.com>\nTo: you@example.org\nSubject: notice\n"
              "Message-ID: <x@example.com>\nContent-Type: text/html; charset=utf-8\n\n")


def pumped(fragment: str, room: int) -> str:
    unit = len(fragment.encode())
    return fragment * max(1, (room - len(END.encode())) // unit) + END


def cases() -> dict[str, tuple[str, str]]:
    """name -> (source, text). Every text fits under the API cap."""
    out: dict[str, tuple[str, str]] = {}
    for name, frag in PUMPS.items():
        out[f"paste:{name}"] = ("paste", pumped(frag, CAP))
        out[f"email_html:{name}"] = ("paste", EMAIL_HEAD + pumped(frag, CAP - len(EMAIL_HEAD.encode())))
    return out


def run(names: list[str], q) -> None:  # executed in the child process
    from app.modules.scamcheck.engine import collect

    all_cases = cases()
    for name in names:
        source, text = all_cases[name]
        q.put(("start", name, 0.0))
        t = time.perf_counter()
        collect(text, source)
        q.put(("done", name, time.perf_counter() - t))
    q.put(("end", "", 0.0))
