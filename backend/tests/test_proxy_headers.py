"""Uvicorn 0.58.0 proxy-header behaviour the ingress design relies on (docs/design/INGRESS.md, Phase 8.1).

Measured against the installed middleware, not assumed: from an allow-listed peer, Uvicorn takes the
rightmost X-Forwarded-For entry that is not itself trusted; duplicate headers are joined first; an
empty header keeps the socket address; any other peer's header is ignored. The reference nginx
replaces the header with its own $remote_addr, so the chain the API sees has exactly one entry.
"""
import asyncio

import pytest
import uvicorn
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

INGRESS = "172.30.0.10"  # the fixed nginx peer in the fixture


def _client_seen(peer: str, *xff: str, trusted: str = INGRESS) -> str:
    seen = {}

    async def app(scope, receive, send):
        seen["client"] = scope["client"][0]

    headers = [(b"x-forwarded-for", v.encode("latin1")) for v in xff]
    scope = {"type": "http", "client": (peer, 40000), "headers": headers}
    asyncio.run(ProxyHeadersMiddleware(app, trusted_hosts=trusted)(scope, None, None))
    return seen["client"]


def test_pinned_version():
    assert uvicorn.__version__ == "0.58.0", "re-measure this file's expectations before upgrading"


def test_uvicorn_058_trusted_peer_chain():
    # Multi-hop chain from the allow-listed peer: the rightmost untrusted entry wins.
    assert _client_seen(INGRESS, "198.51.100.7, 203.0.113.9") == "203.0.113.9"
    # Trusted hops on the right are skipped.
    assert _client_seen(INGRESS, f"198.51.100.7, 203.0.113.9, {INGRESS}") == "203.0.113.9"
    # Duplicate headers are joined in order, then the same rule applies.
    assert _client_seen(INGRESS, "198.51.100.7", "203.0.113.9") == "203.0.113.9"
    # What nginx sends ($remote_addr only): exactly that address.
    assert _client_seen(INGRESS, "203.0.113.9") == "203.0.113.9"
    # Empty header: the socket address is kept, never an empty client.
    assert _client_seen(INGRESS, "") == INGRESS


def test_untrusted_peer_header_is_ignored():
    for xff in ("203.0.113.9", "198.51.100.7, 203.0.113.9", ""):
        assert _client_seen("192.0.2.50", xff) == "192.0.2.50"


@pytest.mark.parametrize("trusted", ["*", ["*"]])
def test_wildcard_trust_takes_the_client_chosen_first_entry(trusted):
    # Why the API must never run with forwarded-allow-ips="*": the leftmost entry is client-controlled.
    assert _client_seen("192.0.2.50", "6.6.6.6, 203.0.113.9", trusted=trusted) == "6.6.6.6"
