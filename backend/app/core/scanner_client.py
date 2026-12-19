"""The one way the API and worker call the isolated scanner (chat.md Topic 2 B, #28-#30).

A bearer token alone authenticates only the caller: a substituted scanner on the internal network
would receive the token and could fabricate Site Scan, Scam Check and breach results. So the
channel is server-authenticated TLS:
- trust only our internal CA (`scanner_ca_file`), never the system store: with `cafile` given,
  `ssl.create_default_context` loads only that file
  (https://docs.python.org/3/library/ssl.html#ssl.create_default_context);
- hostname checked against the certificate (the default for that context);
- no redirects, so the token is never sent anywhere else;
- fail closed: outside `env=development` a plain-HTTP URL refuses the call (so a typo in `env`
  can't turn TLS off), and an https URL without a readable CA file refuses it everywhere."""
import ssl
from functools import lru_cache

import httpx

from app.core.config import get_settings


class InternalServiceUnavailable(httpx.TransportError):
    """Misconfigured channel. A TransportError, so existing `except httpx.HTTPError` paths treat
    it like an internal service that is down: nothing is stored and nothing is relayed."""


class ScannerUnavailable(InternalServiceUnavailable):
    """The scanner-specific form kept for existing callers."""


@lru_cache(maxsize=4)
def _context(ca_file: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # both ends are ours (Python 3.13)
    return ctx


def internal_client(url: str, ca_file: str, token: str, timeout: float,
                    transport: httpx.BaseTransport | None = None,
                    token_header: str = "X-Internal-Token",
                    error_type: type[InternalServiceUnavailable] = InternalServiceUnavailable) -> httpx.Client:
    """Build a pinned, non-redirecting client for one worker-initiated internal service call."""
    if not url or not token:
        raise error_type("internal service not configured")
    if url.startswith("https://"):
        if not ca_file:
            raise error_type("https internal URL without CA file")
        try:
            verify: ssl.SSLContext | bool = _context(ca_file)
        except (OSError, ssl.SSLError):
            raise error_type("internal CA file unreadable") from None
    elif url.startswith("http://") and get_settings().env == "development":
        verify = False  # no TLS at all on this URL; development only
    else:
        raise error_type("internal URL must be https outside development")
    return httpx.Client(
        base_url=url,
        transport=transport,
        verify=verify,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,  # no proxy or CA bundle from the environment
        headers={token_header: token, "Accept-Encoding": "identity"},
    )


def scanner_client(timeout: float, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    s = get_settings()
    return internal_client(s.scanner_url, s.scanner_ca_file, s.effective_scanner_token, timeout,
                           transport, "X-Scanner-Token", ScannerUnavailable)
