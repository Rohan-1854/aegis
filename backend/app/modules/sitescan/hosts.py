"""Hostname validation shared by the API and the scanner (pure, no network)."""
import re
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
BAD = "That doesn't look like a website address."


def normalize_host(raw: str) -> str:
    """Accept 'Example.com', 'https://example.com/path' or 'www.example.com.'; return a bare hostname.
    IP addresses, ports, internal names (no dot) and numeric TLDs are refused."""
    s = (raw or "").strip().lower()
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except ValueError:
            raise ValueError(BAD)
    s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0].rstrip(".")
    try:
        s = s.encode("idna").decode()
    except (UnicodeError, OverflowError):
        raise ValueError(BAD)
    if not HOST_RE.fullmatch(s) or "\n" in s or s.endswith((".local", ".localhost", ".internal", ".lan", ".home.arpa")):
        raise ValueError(BAD)
    return s
