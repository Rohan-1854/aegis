import re

import pytest
from redis.exceptions import ConnectionError, OutOfMemoryError

from app.core import security
from app.main import app
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, make_user
from tests.test_vault_emergency import em  # noqa: F401
from tools.route_inventory import inventory

DEFAULT_WRITES = [(m, r.path) for r in inventory(app) if r.limits == ["write (rate_limit_write)"]
                  for m in r.methods if m in security.WRITE_METHODS]


@pytest.mark.parametrize("method,path", DEFAULT_WRITES)
def test_default_write_routes_charge_once_after_auth(client, monkeypatch, method, path):
    charges = []

    def exhausted(key, limit, window):
        charges.append((key, limit, window))
        return 3

    monkeypatch.setattr(security.limiter, "retry_after", exhausted)
    url = re.sub(r"\{[^}]+\}", "00000000-0000-4000-8000-000000000001", path)
    assert client.request(method, url, headers=ORIGIN, json={}).status_code == 401
    assert not charges
    uid, token = make_user("writes")
    as_user(client, token)
    response = client.request(method, url, headers=ORIGIN, json={})
    assert response.status_code == 429 and response.headers["retry-after"] == "3"
    assert charges == [(f"write:user:{uid}", security.settings.rate_limit_write,
                        security.settings.rate_limit_window_seconds)]


def test_shared_account_budget_does_not_charge_reads_or_other_accounts(client, monkeypatch):
    monkeypatch.setattr(security.settings, "rate_limit_write", 1)
    _, token = make_user("first")
    as_user(client, token)
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/alerts/read", json={}, headers=ORIGIN).status_code == 200
    assert client.delete("/api/alerts/channels/unknown", headers=ORIGIN).status_code == 429
    assert client.post("/api/alerts/test", headers=ORIGIN).status_code == 200
    _, other = make_user("second")
    as_user(client, other)
    assert client.post("/api/alerts/read", json={}, headers=ORIGIN).status_code == 200


@pytest.mark.parametrize("failure,expected", [(None, 429), (ConnectionError, 503), (OutOfMemoryError, 503)])
def test_containment_remains_available(em, monkeypatch, failure, expected):
    client, gid = em["c"], em["gid"]
    as_user(client, em["b"])
    assert client.post(f"/api/vault/emergency/{gid}/request", headers=ORIGIN).status_code == 200
    as_user(client, em["a"])

    if failure:
        def refuse(key, limit, window):
            raise failure()
        monkeypatch.setattr(security.limiter, "retry_after", refuse)
    else:
        security.limiter.reset()
        monkeypatch.setattr(security.settings, "rate_limit_write", 1)
        assert client.post("/api/alerts/read", json={}, headers=ORIGIN).status_code == 200
    assert client.post("/api/alerts/read", json={}, headers=ORIGIN).status_code == expected
    assert client.post(f"/api/vault/emergency/{gid}/deny", headers=ORIGIN).status_code == 200
    assert client.delete(f"/api/vault/emergency/{gid}", headers=ORIGIN).status_code == 204
    assert client.post("/api/auth/sessions/revoke-others", headers=ORIGIN).status_code == 200
    assert client.post("/api/auth/logout", headers=ORIGIN).status_code == 200
