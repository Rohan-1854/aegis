import os
import secrets
import socket
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from redis.exceptions import ConnectionError, NoPermissionError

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
