"""Route security policy, checked against the live app (tools/route_inventory.py).

A new endpoint fails CI here unless it is protected or someone writes down why it isn't:
- every route needs sign-in, unless it is in PUBLIC with a reason;
- every public route that changes state must be rate-limited;
- signed-in routes that change state and have no rate limit are a known gap (UNLIMITED_WRITES,
  chat.md #144). The list may only shrink: a new unlimited write route fails the build.
"""
from app.core.security import OriginCheckMiddleware, SecurityHeadersMiddleware
from app.main import app
from tools.route_inventory import inventory

# (method, path) -> why it is reachable without signing in.
PUBLIC = {
    ("GET", "/api/health"): "liveness probe; returns no data",
    ("GET", "/api/alerts/config"): "which alert channels the server offers; bot name and VAPID public key are public by design",
    ("POST", "/api/auth/register/options"): "sign-up starts here",
    ("POST", "/api/auth/register/verify"): "sign-up",
    ("POST", "/api/auth/login/options"): "sign-in starts here",
    ("POST", "/api/auth/login/verify"): "sign-in",
    ("POST", "/api/auth/recovery/options"): "account recovery with an offline code (Phase 8.2)",
    ("POST", "/api/auth/recovery/verify"): "account recovery with an offline code (Phase 8.2)",
    ("POST", "/api/scamcheck"): "Scam Check works without an account",
}

# Signed-in, state-changing, no rate limit today. Only remove entries; never add.
UNLIMITED_WRITES = {
    ("POST", "/api/alerts/channels/push"), ("DELETE", "/api/alerts/channels/{cid}"),
    ("PUT", "/api/alerts/channels/{cid}"), ("POST", "/api/alerts/read"),
    ("POST", "/api/auth/logout"), ("POST", "/api/auth/sessions/revoke-others"),
    ("POST", "/api/sites"), ("DELETE", "/api/sites/{sid}"),
    ("DELETE", "/api/vault/emergency/{gid}"), ("POST", "/api/vault/emergency/{gid}/confirm"),
    ("POST", "/api/vault/emergency/{gid}/deny"), ("POST", "/api/vault/family"),
    ("PUT", "/api/vault/health"), ("POST", "/api/vault/setup"),
    ("POST", "/api/vault/unlock-methods/prf"), ("DELETE", "/api/vault/unlock-methods/{method_id}"),
    ("DELETE", "/api/vault/vaults/{vault_id}"), ("DELETE", "/api/vault/vaults/{vault_id}/files/{file_id}"),
    ("PUT", "/api/vault/vaults/{vault_id}/files/{file_id}/chunks/{index}"),
    ("POST", "/api/vault/vaults/{vault_id}/files/{file_id}/complete"),
    ("DELETE", "/api/vault/vaults/{vault_id}/invites/{invite_id}"),
    ("POST", "/api/vault/vaults/{vault_id}/invites/{invite_id}/confirm"),
    ("POST", "/api/vault/vaults/{vault_id}/items"), ("DELETE", "/api/vault/vaults/{vault_id}/items/{item_id}"),
    ("PUT", "/api/vault/vaults/{vault_id}/items/{item_id}"), ("DELETE", "/api/vault/vaults/{vault_id}/members/me"),
    ("POST", "/api/vault/vaults/{vault_id}/rotate"),
}

ROUTES = inventory(app)


def _keys(route):
    return {(m, route.path) for m in route.methods if m != "HEAD"}


def test_inventory_sees_the_whole_app():
    # Guards the walker itself: if FastAPI changes how routers nest, this count collapses.
    assert len(ROUTES) >= 80
    assert any(r.path.startswith("/api/vault/") for r in ROUTES)


def test_every_public_route_is_listed_with_a_reason():
    public = {k for r in ROUTES if not r.signed_in for k in _keys(r)}
    assert public - PUBLIC.keys() == set(), "new route reachable without sign-in: add auth, or list it in PUBLIC with a reason"


def test_public_writes_are_rate_limited():
    bad = [k for r in ROUTES if not r.signed_in and r.writes and not r.limits for k in _keys(r)]
    assert bad == []


def test_no_new_unlimited_writes():
    unlimited = {k for r in ROUTES if r.signed_in and r.writes and not r.limits for k in _keys(r)}
    assert unlimited - UNLIMITED_WRITES == set(), "new state-changing route without a rate limit"


def test_unlimited_list_only_shrinks():
    limited = {k for r in ROUTES if r.limits for k in _keys(r)}
    assert UNLIMITED_WRITES & limited == set(), "route now rate-limited: remove it from UNLIMITED_WRITES"


def test_global_request_guards_are_installed():
    installed = {m.cls for m in app.user_middleware}
    assert {OriginCheckMiddleware, SecurityHeadersMiddleware} <= installed
