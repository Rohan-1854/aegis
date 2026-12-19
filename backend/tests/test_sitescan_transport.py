"""The API's side of the scanner channel, over a mocked HTTP transport (no network).

The reply is bounded before decoding, must be a JSON object, error text is relayed only when
it is one we wrote, and nothing is stored when any of that fails (review chat.md #26)."""
import gzip
import json

import httpx
import pytest

from app.modules.sitescan import routes as site_routes
from tests.conftest import ORIGIN
from tests.test_sitescan import fake_result
from tests.test_vault_family import person


def _serve(monkeypatch, scan_reply):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/site-verify":
            return httpx.Response(200, json={"method": None})
        assert request.headers["accept-encoding"] == "identity"
        assert request.headers["x-scanner-token"]
        return scan_reply(json.loads(request.content))

    monkeypatch.setattr(site_routes, "_transport", httpx.MockTransport(handler))
    # conftest blanks the scanner URL so API tests never reach a network; this one is served by the mock.
    monkeypatch.setattr(site_routes.get_settings(), "scanner_url", "http://scanner.test")
    person(client_ref["c"], "alice")
    return client_ref["c"].post("/api/sites", json={"host": "example.org"}, headers=ORIGIN).json()["id"]


client_ref = {}


@pytest.fixture(autouse=True)
def _client(client):
    client_ref["c"] = client


def _scan(client, sid):
    return client.post(f"/api/sites/{sid}/scan", headers=ORIGIN)


def test_valid_reply_end_to_end(client, monkeypatch):
    sid = _serve(monkeypatch, lambda body: httpx.Response(200, json=fake_result(body["host"], body["deep"])))
    r = _scan(client, sid)
    assert r.status_code == 200 and r.json()["coverage"] == "passive"
    assert client.get("/api/sites").json()[0]["last"] is not None


@pytest.mark.parametrize("reply", [
    lambda b: httpx.Response(200, content=b'{"a": "' + b"x" * site_routes.MAX_REPLY + b'"}'),   # too big
    lambda b: httpx.Response(200, content=b"{not json"),                                         # malformed
    lambda b: httpx.Response(200, json=[fake_result(b["host"], b["deep"])]),                     # not an object
    lambda b: httpx.Response(200, content=gzip.compress(json.dumps(fake_result(b["host"], b["deep"])).encode()),
                             headers={"content-encoding": "gzip"}),                              # compressed
    lambda b: httpx.Response(500, content=b"x" * (site_routes.MAX_REPLY + 1)),                  # big error body
    lambda b: httpx.Response(502, json={"detail": "lookup failed: internal secret"}),
    lambda b: httpx.Response(200, content=b"[" * 200_000 + b"]" * 50_000),                      # nesting bomb
])
def test_bad_replies_are_refused_and_not_stored(client, monkeypatch, reply):
    sid = _serve(monkeypatch, reply)
    r = _scan(client, sid)
    assert r.status_code == 503 and r.json()["detail"] == "Site Scan is not available right now"
    assert client.get("/api/sites").json()[0]["last"] is None


def test_only_our_own_error_text_is_relayed(client, monkeypatch):
    sid = _serve(monkeypatch, lambda b: httpx.Response(422, json={"detail": "<script>evil</script> internal path /srv"}))
    r = _scan(client, sid)
    assert r.status_code == 422 and r.json()["detail"] == "We couldn't scan that address"

    known = "We couldn't reach that website. Check the address."
    monkeypatch.setattr(site_routes, "_transport", httpx.MockTransport(lambda req: httpx.Response(422, json={"detail": known})))
    assert _scan(client, sid).json()["detail"] == known


@pytest.mark.parametrize("detail", [["We couldn't reach that website. Check the address."], {"x": 1}, 7, None])
def test_non_string_error_detail_is_generic(client, monkeypatch, detail):
    sid = _serve(monkeypatch, lambda b: httpx.Response(422, json={"detail": detail}))
    r = _scan(client, sid)
    assert r.status_code == 422 and r.json()["detail"] == "We couldn't scan that address"
