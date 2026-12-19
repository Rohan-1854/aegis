import os
import re
import secrets
import socket
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi import APIRouter
from redis.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConnectionError,
    NoPermissionError,
    OutOfMemoryError,
    TimeoutError,
)

from app import main
from app.core import security
from app.core.config import Settings
from app.core.limits import RedisLimiter, network_key
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, make_user


def test_network_grouping():
    assert network_key("::ffff:192.0.2.1") == network_key("192.0.2.1")
    assert network_key("2001:db8::1") == network_key("2001:db8::ff")
    assert network_key("2001:db8:0:1::1") != network_key("2001:db8::1")
    assert network_key("invalid") == "unknown"


def test_missing_redis_configuration():
    with pytest.raises(ValueError):
        RedisLimiter(Settings(env="production", redis_host="", redis_password=""))


def test_ip_and_account_limits(client, monkeypatch):
    uid, token = make_user("limit")
    as_user(client, token)
    seen = []

    def record(key, limit, window):
        seen.append(key)
        return 0

    monkeypatch.setattr(security.limiter, "retry_after", record)
    assert client.get("/api/vault/keys", headers={"X-Forwarded-For": "192.0.2.45"}).status_code == 200
    assert seen == ["vault_keys:ip:unknown", f"vault_keys:user:{uid}"]


def _limited_routes():
    dependency_type = security.rate_limit("inventory", "rate_limit_auth").__code__
    for router in vars(main).values():
        if not isinstance(router, APIRouter):
            continue
        for route in router.routes:
            for dependency in route.dependencies:
                callback = dependency.dependency
                if getattr(callback, "__code__", None) is dependency_type:
                    for method in route.methods:
                        yield pytest.param(method, route.path, id=f"{method} {route.path}")


ROUTES = list(_limited_routes())


def test_route_inventory_is_complete():
    # Revisit the outage policy whenever a protected route is added or removed.
    assert len(ROUTES) == 32
    assert ("POST", "/api/alerts/channels/telegram/confirm") in [tuple(r.values) for r in ROUTES]


@pytest.mark.parametrize("method,path", ROUTES)
def test_route_charges_validated_account(client, monkeypatch, method, path):
    uid, token = make_user("inventory")
    as_user(client, token)
    charges = []

    public = path in {"/api/auth/register/options", "/api/auth/register/verify",
                      "/api/auth/login/options", "/api/auth/login/verify",
                      "/api/auth/recovery/options", "/api/auth/recovery/verify"}

    def charge(key, limit, window):
        charges.append(key)
        # Stop before the handler can perform work. Public auth only checks IP.
        return 1 if ":user:" in key or public else 0

    monkeypatch.setattr(security.limiter, "retry_after", charge)
    url = re.sub(r"\{[^}]+\}", "00000000-0000-4000-8000-000000000001", path)
    response = client.request(method, url, headers=ORIGIN, json={})
    assert response.status_code == 429
    bucket = charges[0].split(":")[0]
    expected = [f"{bucket}:ip:unknown"]
    if not public:
        expected.append(f"{bucket}:user:{uid}")
    assert charges == expected


def test_username_lookup_is_registration_only():
    import ast
    from pathlib import Path

    root = Path(main.__file__).parent
    uses = []
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_bytes(), filename=str(path))
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        for node in ast.walk(tree):
            name = node.id if isinstance(node, ast.Name) else getattr(node, "attr", None)
            if name not in {"_username_taken", "aegis_username_taken"}:
                continue
            assert path == root / "modules" / "auth" / "routes.py"
            scope = parents[node]
            while not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                scope = parents[scope]
            uses.append((name, getattr(scope, "name", None)))
    assert sorted(uses) == [("_username_taken", "register_options"), ("_username_taken", "register_verify"),
                            ("aegis_username_taken", "_username_taken")]


@pytest.mark.parametrize("route", ["register", "login"])
def test_throttled_ceremony_creates_no_challenge(client, monkeypatch, route):
    from sqlalchemy import select
    from app.core.db import Challenge, SessionLocal

    charges = []

    def throttle(key, limit, window):
        charges.append(key)
        return 1

    monkeypatch.setattr(security.limiter, "retry_after", throttle)
    with SessionLocal() as db:
        before = set(db.scalars(select(Challenge.id)))
    response = client.post(f"/api/auth/{route}/options", headers=ORIGIN,
                           json={"username": "sample", "display_name": "Sample"})
    assert response.status_code == 429
    assert charges == ["auth:ip:unknown"]
    with SessionLocal() as db:
        assert set(db.scalars(select(Challenge.id))) == before


def test_outage_policy(client, monkeypatch):
    def down(*args):
        raise ConnectionError("unavailable")

    monkeypatch.setattr(security.limiter, "retry_after", down)
    assert client.get("/api/health").status_code == 200
    assert client.post("/api/scamcheck", headers=ORIGIN, json={"content": "hi"}).status_code == 503
    assert client.post("/api/auth/login/options", headers=ORIGIN).status_code == 503
    assert client.get("/api/vault/keys").status_code == 401
    _, token = make_user("outage")
    as_user(client, token)
    assert client.get("/api/vault/keys").status_code == 200
    assert client.post("/api/auth/logout", headers=ORIGIN).status_code == 200


def test_denial_is_not_an_outage(client, monkeypatch):
    monkeypatch.setattr(security.limiter, "retry_after", lambda *args: 7)
    response = client.get("/api/vault/keys")
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "7"


def test_connection_refusal(client, monkeypatch):
    # Reserve an unused local port without listening on it.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        shared = RedisLimiter(Settings(redis_host="127.0.0.1", redis_port=reserved.getsockname()[1],
                                       redis_password=secrets.token_hex(32)))
        monkeypatch.setattr(security, "limiter", shared)
        try:
            assert client.post("/api/scamcheck", headers=ORIGIN, json={"content": "hi"}).status_code == 503
            _, token = make_user("refused")
            as_user(client, token)
            assert client.get("/api/vault/keys").status_code == 200
        finally:
            shared.client.close()


@pytest.mark.parametrize("error", [OutOfMemoryError, AuthenticationError, AuthorizationError, NoPermissionError])
def test_vault_keys_fail_closed_on_non_transport_redis_errors(client, monkeypatch, error):
    def fail(*args):
        raise error("Redis failure")

    monkeypatch.setattr(security.limiter, "retry_after", fail)
    assert client.post("/api/scamcheck", headers=ORIGIN, json={"content": "hi"}).status_code == 503
    _, token = make_user("non-transport")
    as_user(client, token)
    assert client.get("/api/vault/keys").status_code == 503


@pytest.mark.parametrize("error", [ConnectionError, TimeoutError])
def test_vault_keys_remain_available_on_transport_errors(client, monkeypatch, error):
    _, token = make_user("transport")
    as_user(client, token)

    def down(*args):
        raise error("Redis unavailable")

    monkeypatch.setattr(security.limiter, "retry_after", down)
    assert client.get("/api/vault/keys").status_code == 200


@pytest.mark.skipif(not os.environ.get("TEST_REDIS_OOM_PORT"), reason="dedicated saturated Redis service required")
def test_real_redis_oom_fails_closed_for_vault_keys(client, monkeypatch):
    settings = Settings(redis_host="127.0.0.1", redis_port=int(os.environ["TEST_REDIS_OOM_PORT"]),
                        redis_password=os.environ["TEST_REDIS_PASSWORD"])
    saturated = RedisLimiter(settings)
    monkeypatch.setattr(security, "limiter", saturated)
    _, token = make_user("real-oom")
    as_user(client, token)
    try:
        assert saturated.client.ping()
        with pytest.raises(OutOfMemoryError):
            saturated.retry_after("saturation-preflight", 1, 60)
        response = client.get("/api/vault/keys")
        assert response.status_code == 503
        assert response.json()["detail"] == "Rate limiting temporarily unavailable."
    finally:
        saturated.client.close()


@pytest.mark.skipif(not os.environ.get("TEST_REDIS_PORT"), reason="dedicated Redis service required")
def test_shared_window_and_acl():
    settings = Settings(redis_host="127.0.0.1", redis_port=int(os.environ["TEST_REDIS_PORT"]),
                        redis_password=os.environ["TEST_REDIS_PASSWORD"])
    workers = [RedisLimiter(settings) for _ in range(2)]
    key = secrets.token_hex(16)
    try:
        assert workers[0].client.ping()
        with ThreadPoolExecutor(max_workers=8) as pool:
            replies = list(pool.map(lambda i: workers[i % 2].retry_after(key, 5, 30), range(32)))
        assert replies.count(0) == 5
        assert all(0 <= wait <= 30 for wait in replies)
        assert workers[0].retry_after(key + "other", 1, 1) == 0
        assert workers[1].retry_after(key + "other", 1, 1) == 1
        time.sleep(1.1)
        assert workers[1].retry_after(key + "other", 1, 1) == 0
        with pytest.raises(NoPermissionError):
            workers[0].client.zcard("outside-namespace")
        with pytest.raises(NoPermissionError):
            workers[0].client.get("rl:unused")
    finally:
        for worker in workers:
            worker.client.close()
