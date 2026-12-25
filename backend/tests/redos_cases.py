"""ReDoS regression cases for the Scam Check engine and the Site Scan scanner (chat.md, Topic 2 H).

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
    # Words from patterns.py that start a bounded gap or a "these near each other" rule.
    "otp": "otp ", "otp_share": "otp share ", "do_not": "do not ", "is_your": "is your ", "apk": "a.apk ", "vip": "vip a ",
    "will_be": "will be a ", "or_we_will": "or we will ", "power_cut": "power disconnect ", "call": "call ", "phone": "9876543210 ",
    "i_am": "i am a ", "press": "press 1 ", "mistake": "by mistake send back ", "hindi_cut": "बिजली काट ", "hindi_otp": "ओटीपी साझा ",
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


# ------------------------------------------------------------------ scanner (untrusted website and DNS data)
# Caps come from the code that reads the data: DoH replies are read up to 64,000 bytes
# (scanner/sitescan.py doh()), a header line up to 65,536 bytes (http.client), and exposure
# probe bodies up to 32,768 bytes (exposure_checks()).
DOH_BODY_CAP, HEADER_CAP, PROBE_CAP = 64_000, 65_536, 32_768
SCANNER_PUMPS = {
    "quote_bs": '"\\', "quote": '"', "bs": "\\", "space": " ", "word": "a", "digits": "1",
    "script_src": "script-src ", "max_age": "max-age=", "max_age_sp": "max-age ", "p_eq": "p=", "p_sp": "p ",
    "all": "+all", "upper_nl": "ABC\n", "upper": "A", "ref": "ref: ", "semicolon": ";",
}
SCANNER_TARGETS = ("doh_txt", "headers", "email", "caa", "probes")


def scanner_text(target: str, frag: str) -> str:
    if target == "doh_txt":  # JSON escaping can double every character
        return pumped(frag, DOH_BODY_CAP // 2 - 100)
    if target == "headers":
        return pumped(frag, HEADER_CAP - 100)
    if target in ("email", "caa"):  # one TXT/CAA value from a DoH reply
        return pumped(frag, DOH_BODY_CAP // 2 - 100)
    return pumped(frag, PROBE_CAP)


def scanner_cases() -> dict[str, tuple[str, str]]:
    out = {f"scanner_{t}:{n}": (f"scanner:{t}", scanner_text(t, f))
           for t in SCANNER_TARGETS for n, f in SCANNER_PUMPS.items()}
    # Remaining remote-response parsers (THREAT_MODEL.md, ReDoS row): the HIBP range reply, read up to
    # HIBP_BODY_CAP bytes, and the Code Guard proof file, read up to PROOF_MAX bytes.
    out.update({f"hibp:{n}": ("scanner:hibp", pumped(f, HIBP_BODY_CAP - 100)) for n, f in {**SCANNER_PUMPS, **HIBP_PUMPS}.items()})
    out.update({f"proof:{n}": ("scanner:proof", proof_text(f)) for n, f in {**SCANNER_PUMPS, **PROOF_PUMPS}.items()})
    out.update({f"codeguard:{n}": ("scanner:codeguard", codeguard_text(f))
                for n, f in {**SCANNER_PUMPS, **CODEGUARD_PUMPS}.items()})
    # Notifier inputs are short (Delivery.email max_length=254; Telegram text over 128 is dropped
    # before matching), so these cases pump to those caps, not the Scam Check cap.
    out.update({f"notifier_email:{n}": ("scanner:notifier_email", pumped(f, EMAIL_CAP)) for n, f in NOTIFIER_PUMPS.items()})
    out.update({f"notifier_start:{n}": ("scanner:notifier_start", pumped(f, START_CAP)) for n, f in NOTIFIER_PUMPS.items()})
    return out


EMAIL_CAP, START_CAP = 254, 128
NOTIFIER_PUMPS = {
    "dots": ".", "dot_label": "a.", "hyphen_label": "a-", "word": "a", "at": "a@", "at_dot": "@a.", "dotdot": "..",
    "tld": "a.bc", "start": "/start ", "start_at": "/start@", "token": "A_-", "space": " ",
}


# Code Guard reads repository files up to MAX_FILE (1 MiB) each. Lines over MAX_LINE (2,000) are
# skipped by the line-based checks, so each case fills a whole file with lines just under that,
# which also feeds the whole-text patterns (lockfiles, go.mod, workflows) a 1 MiB input.
CODEGUARD_PUMPS = {
    "toml_pkg": '[[package]]\nname = "', "toml_ws": "[[package]] \t", "go_req": "require a.bc/", "go_ver": "a.bc/d v1",
    "req": "a==", "req_extra": "a[", "aws": "AKIA", "gh": "ghp_", "slack": "xoxb-", "oai": "sk-proj-", "ant": "sk-ant-api01-",
    "tg": "12345678:AA", "db_url": "postgres://a:", "generic": "api_key=", "generic_q": 'password = "',
    "expr": "${{ github.event.", "expr_sp": "${{ ", "uses": "- uses: a@", "run": "- run: ", "perm": "permissions: ",
    "prt": "pull_request_target ", "runs_on": "runs-on: [",
}


HIBP_BODY_CAP = 2_000_000  # scanner/intel.py pwned_range: max_body
HIBP_PUMPS = {"hex": "0123456789ABCDEF", "hex_colon": "0" * 35 + ":", "digits": "9", "hex_line": "0" * 35 + ":1\n",
              "near_line": "0" * 34 + ":1\n", "colon": ":"}
PROOF_PUMPS = {"prefix": "aegis-verify=", "token": "A_-", "near": "aegis-verify=" + "a" * 19 + "\n", "eq": "="}


def proof_text(frag: str) -> str:
    from scanner.codeguard import PROOF_MAX
    return pumped(frag, PROOF_MAX - 10)


def codeguard_text(frag: str) -> str:
    from scanner.codeguard import MAX_FILE, MAX_LINE
    line = pumped(frag, MAX_LINE - 10)
    return "\n".join([line] * (MAX_FILE // (len(line.encode()) + 1)))


def run_scanner(target: str, text: str) -> None:
    import json

    from scanner import sitescan
    from scanner.netguard import FetchResult

    if target == "doh_txt":
        body = json.dumps({"Answer": [{"type": 16, "data": text}]}).encode()
        assert len(body) <= DOH_BODY_CAP
        sitescan.doh("example.org", "TXT", fetch=lambda url, **k: FetchResult(status=200, body=body))
    elif target == "headers":
        names = ("content-security-policy", "strict-transport-security", "server", "x-powered-by", "set-cookie",
                 "referrer-policy", "x-frame-options", "x-content-type-options")
        sitescan.header_checks(FetchResult(status=200, headers=[(n, text) for n in names]))
    elif target == "email":
        def dns(name, rtype):
            if rtype == "MX":
                return ["10 mx.example.org."]
            if name.startswith("_dmarc."):
                return ["v=DMARC1; " + text]
            return ["v=spf1 " + text, text]
        sitescan.email_checks("example.org", dns)
    elif target == "caa":
        sitescan.dns_checks("example.org", lambda name, rtype: [text])
    elif target == "codeguard":
        from scanner import codeguard
        raw = text.encode()
        assert len(raw) <= codeguard.MAX_FILE
        codeguard.secret_hits("app/settings.py", text)
        codeguard.parse_dependencies({"poetry.lock": raw, "Cargo.lock": raw, "go.mod": raw, "requirements.txt": raw})
        codeguard.workflow_checks({".github/workflows/ci.yml": raw})
        codeguard.hygiene_checks(text.splitlines()[:50], False, True)
    elif target == "hibp":
        from scanner import intel
        body = text.encode("ascii", "replace")
        assert len(body) <= HIBP_BODY_CAP
        try:
            intel.pwned_range("ABCDE", fetch=lambda url, **k: FetchResult(status=200, body=body))
        except intel.BlockedRequest:
            pass  # rejected as malformed: the timing is what's measured
    elif target == "proof":
        from scanner import codeguard
        body = text.encode()
        assert len(body) <= codeguard.PROOF_MAX
        codeguard.proof_present("octo/demo", "0" * 40, "0" * 64,
                                fetch=lambda url, **k: FetchResult(status=200, body=body))
    elif target == "notifier_email":
        from notifier.main import EMAIL_RE
        assert len(text) <= EMAIL_CAP
        EMAIL_RE.fullmatch(text)
        EMAIL_RE.fullmatch(text[:-2] + "@a.bc")
    elif target == "notifier_start":
        from notifier.main import START_TOKEN_RE
        assert len(text) <= START_CAP
        START_TOKEN_RE.fullmatch(text.strip())
    else:
        raw = text.encode()
        for _, _, looks_real in sitescan.PROBES:
            looks_real(raw)


def run(names: list[str], q) -> None:  # executed in the child process
    from app.modules.scamcheck.engine import collect
    import notifier.main  # noqa: F401  imported before timing, so a case measures only its regex work

    all_cases = {**cases(), **scanner_cases()}
    for name in names:
        source, text = all_cases[name]
        q.put(("start", name, 0.0))
        t = time.perf_counter()
        if source.startswith("scanner:"):
            run_scanner(source.split(":", 1)[1], text)
        else:
            collect(text, source)
        q.put(("done", name, time.perf_counter() - t))
    q.put(("end", "", 0.0))
