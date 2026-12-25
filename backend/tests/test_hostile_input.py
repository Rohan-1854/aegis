"""Hostile input at every door: whatever is sent, the API answers with a clean refusal, never a crash.

Every write route gets a correct body in which one field at a time is replaced by something nasty.
Every route with an id in its address gets nasty ids. New routes fail here until a body is listed.
"""
import copy
import json
import secrets
import uuid

import pytest
from fastapi.testclient import TestClient
from webauthn.helpers import bytes_to_base64url

from app.core.db import Credential, SessionLocal
from app.core.security import limiter
from app.main import app
from app.modules.sitescan.models import Site
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, b64, env, make_user, setup_body
from tests.test_vault_family import ecies
from tools.route_inventory import inventory

U, NOBODYS = str(uuid.uuid4()), str(uuid.uuid4())
CRED = {"id": "AAAA", "rawId": "AAAA", "type": "public-key", "clientExtensionResults": {},
        "response": {"clientDataJSON": "e30", "attestationObject": "oA", "authenticatorData": "AAAA",
                     "signature": "AAAA", "userHandle": "AAAA", "transports": ["internal"]}}
FINISH = {"challenge_id": U, "credential": CRED}
CODE = "00000-00000-00000-00000-000000"
ROTATION = {"epoch": 2, "members": [{"user_id": U, "wrapped_vk": ecies(), "enc_pin": env()}], "enc_name": env(),
            "items": [{"id": U, "version": 2, "enc_key": env(), "data": env()}], "files": [{"id": U, "enc_key": env()}],
            "drop_items": [{"id": U, "version": 1}], "drop_files": [{"id": U, "item_id": U}]}

BODIES = {
    "POST /api/auth/register/options": {"username": "someone", "display_name": "Someone"},
    "POST /api/auth/register/verify": FINISH,
    "POST /api/auth/login/verify": FINISH,
    "POST /api/auth/recovery/options": {"code": CODE},
    "POST /api/auth/recovery/verify": {"code": CODE, "challenge_id": "0" * 64, "credential": CRED},
    "POST /api/auth/recovery/issue": FINISH,
    "POST /api/auth/passkeys/add/confirm": FINISH,
    "POST /api/auth/passkeys/add/finish": {**FINISH, "nickname": "My phone"},
    "POST /api/auth/passkeys/{passkey_id}/remove": FINISH,
    "POST /api/scamcheck": {"content": "hello", "source": "paste", "online": False},
    "POST /api/alerts/read": {"ids": [U]},
    "POST /api/alerts/channels/email": {"email": "someone@example.com"},
    "POST /api/alerts/channels/{cid}/verify": {"code": "0123456789"},
    "POST /api/alerts/channels/telegram/confirm": {"code": "01234567"},
    "POST /api/alerts/channels/push": {"endpoint": "https://fcm.googleapis.com/fcm/send/x", "label": "Phone",
                                       "keys": {"p256dh": "BA" + "A" * 85, "auth": b64(16)}},
    "PUT /api/alerts/channels/{cid}": {"min_severity": "high"},
    "POST /api/sites": {"host": "example.com"},
    "POST /api/code": {"repo": "owner/name"},
    "POST /api/code/{rid}/scan": {"osv_opt_in": False},
    "POST /api/vault/setup": setup_body(),
    "POST /api/vault/unlock-methods/prf": {"credential_id": b64(32), "salt": b64(16), "wrapped_uk": env()},
    "PUT /api/vault/health": {"score": 1, "total": 1, "weak": 1, "reused": 1, "breached": 1, "expiring": 1,
                              "breach_checked": True},
    "POST /api/vault/family": {"id": U, "wrapped_vk": ecies(), "enc_name": env(), "enc_pin": env()},
    "POST /api/vault/vaults/{vault_id}/items": {"id": U, "enc_key": env(), "data": env(), "epoch": 1},
    "PUT /api/vault/vaults/{vault_id}/items/{item_id}": {"version": 2, "data": env()},
    "POST /api/vault/vaults/{vault_id}/items/{item_id}/files": {
        "epoch": 1, "id": U, "enc_key": env(), "enc_meta": env(), "chunk_count": 1, "total_bytes": 65564},
    "POST /api/vault/vaults/{vault_id}/invites": {"id": U, "enc_secret": env(), "epoch": 1},
    "POST /api/vault/vaults/{vault_id}/invites/{invite_id}/confirm": {"epoch": 1, "wrapped_vk": ecies(), "enc_pin": env()},
    "POST /api/vault/invites/{invite_id}/accept": {"mac": b64(32)},
    "POST /api/vault/vaults/{vault_id}/rotate": ROTATION,
    "POST /api/vault/emergency": {"id": U, "enc_secret": env(), "wait_hours": 48},
    "POST /api/vault/emergency/{gid}/confirm": {"wrapped_vk": ecies()},
    "POST /api/vault/emergency/invite/{gid}/accept": {"mac": b64(32)},
}
# Writes that take no JSON body (the chunk upload takes raw bytes, tested in test_vault_files.py).
NO_BODY = {
    "POST /api/auth/login/options", "POST /api/auth/logout", "POST /api/auth/sessions/revoke-others",
    "POST /api/auth/recovery/issue/options", "POST /api/auth/passkeys/add/options",
    "POST /api/auth/passkeys/{passkey_id}/remove/options", "POST /api/alerts/test",
    "POST /api/alerts/channels/{cid}/resend", "POST /api/alerts/channels/telegram",
    "POST /api/sites/{sid}/verify", "POST /api/sites/{sid}/scan",
    "POST /api/code/{rid}/challenge", "POST /api/code/{rid}/verify",
    "POST /api/vault/emergency/{gid}/deny", "POST /api/vault/emergency/{gid}/request",
    "POST /api/vault/vaults/{vault_id}/files/{file_id}/complete",
    "PUT /api/vault/vaults/{vault_id}/files/{file_id}/chunks/{index}",
}
NASTY = {
    "null": None, "true": True, "zero": 0, "minus": -1, "huge": 10 ** 40, "float": 1.5, "empty": "", "space": " ",
    "nul": "a\x00b", "half-emoji": "\ud800", "emoji": "\U0001f600", "rtl": "\u202egnp.exe", "newline": "a\nb\r\nc",
    "long": "A" * 20_000, "sql": "' OR 1=1; DROP TABLE users;--", "html": "<script>alert(1)</script>",
    "path": "../../../../etc/passwd", "list": [], "dict": {}, "nested": [[[[{}]]]], "odd-base64": "A",
    "many": ["x"] * 500,
}
RAW = {
    "nothing": b"", "not json": b"{", "just null": b"null", "a list": b"[]", "a number": b"1", "NaN": b'{"a": NaN}',
    "deep": b"[" * 100_000, "deep objects": b'{"a":' * 50_000, "bad utf-8": b'{"a": "\xff\xfe"}',
    "huge number": b"9" * 10_000, "same key twice": b'{"code": 1, "code": 2}',
}
IDS = ["%00", "a%00b", "%0A", "%F0%9F%98%80", "%ED%A0%80", "%FF", "..%2F..%2Fetc%2Fpasswd", "' OR '1'='1",
       "0", "-1", "9" * 40, "x" * 3000, "null", NOBODYS, NOBODYS.upper(), "{" + NOBODYS + "}", "urn:uuid:" + NOBODYS]
ROUTES = inventory(app)


def key(route):
    return f"{next(m for m in route.methods if m != 'HEAD')} {route.path}"


def leaves(value, at=()):
    """Every spot in a body, the whole body included."""
    yield at
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, (*at, k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from leaves(v, (*at, i))


def targets(body):
    """Like leaves, but the parts of an encrypted envelope (the same everywhere) only once per body."""
    seen = set()
    for at in leaves(body):
        if "credential" in at[:-1]:
            continue  # test_malformed_passkey_replies goes further into these
        if at and at[-1] in ("v", "iv", "ct", "epk"):
            if at[-1] in seen:
                continue
            seen.add(at[-1])
        yield at


def replaced(body, at, value):
    if not at:
        return value
    out = copy.deepcopy(body)
    spot = out
    for step in at[:-1]:
        spot = spot[step]
    spot[at[-1]] = value
    return out


@pytest.fixture(scope="module")
def world():
    """One signed-in person with a vault, an item, a website and a push channel to aim at."""
    with TestClient(app, raise_server_exceptions=False) as c:
        limiter.reset()
        uid, token = make_user("hostile")
        as_user(c, token)
        body = setup_body()
        vid, iid = body["personal_vault"]["id"], str(uuid.uuid4())
        assert c.post("/api/vault/setup", json=body, headers=ORIGIN).status_code == 201
        assert c.post(f"/api/vault/vaults/{vid}/items", json={"id": iid, "enc_key": env(), "data": env()},
                      headers=ORIGIN).status_code == 201
        ch = c.post("/api/alerts/channels/push", json=BODIES["POST /api/alerts/channels/push"], headers=ORIGIN).json()
        with SessionLocal() as db:
            site = Site(user_id=uid, host="example.net", verify_token=secrets.token_urlsafe(24))
            db.add(site)
            db.commit()
            ids = {"vault_id": vid, "item_id": iid, "cid": ch["id"], "sid": site.id, "index": "0",
                   "prefix": "ABCDE", "user_id": uid}
        yield c, token, ids


def send(world, method, path, **kw):
    c, token, _ = world
    limiter.reset()
    as_user(c, token)
    return c.request(method, path, headers={**ORIGIN, "Content-Type": "application/json"}, **kw)


def test_every_write_is_covered():
    writes = {key(r) for r in ROUTES if r.writes and "DELETE" not in r.methods}
    assert writes == BODIES.keys() | NO_BODY, "add the new route's body to BODIES (or to NO_BODY)"


@pytest.mark.parametrize("kind", NASTY)
@pytest.mark.parametrize("route", BODIES)
def test_one_bad_field(world, route, kind):
    method, path = route.split(" ")
    path = path.format_map({**dict.fromkeys(("rid", "gid", "invite_id", "file_id", "passkey_id"), U), **world[2]})
    bad = []
    for at in targets(BODIES[route]):
        body = json.dumps(replaced(BODIES[route], at, NASTY[kind])).encode()
        r = send(world, method, path, content=body)
        if r.status_code >= 500 and r.status_code != 503:  # 503: a service this test doesn't run
            bad.append((".".join(map(str, at)), r.status_code))
    assert bad == []


@pytest.mark.parametrize("kind", RAW)
@pytest.mark.parametrize("route", BODIES)
def test_broken_json(world, route, kind):
    method, path = route.split(" ")
    path = path.format_map({**dict.fromkeys(("rid", "gid", "invite_id", "file_id", "passkey_id"), U), **world[2]})
    assert send(world, method, path, content=RAW[kind]).status_code < 500


@pytest.mark.parametrize("bad_id", IDS, ids=lambda s: s.replace(NOBODYS, "uuid").replace(NOBODYS.upper(), "UUID")[:24])
@pytest.mark.parametrize("route", [key(r) for r in ROUTES if "{" in r.path])
def test_bad_ids_in_the_address(world, route, bad_id):
    method, path = route.split(" ")
    names = [p[1:-1] for p in path.split("/") if p.startswith("{")]
    known = {**dict.fromkeys(names, U), **{k: v for k, v in world[2].items() if k in names}}
    for name in names:
        r = send(world, method, path.format_map({**known, name: bad_id}),
                 content=json.dumps(BODIES.get(route)).encode() if route in BODIES else None)
        assert r.status_code < 500 or r.status_code == 503, (name, r.status_code, r.text[:200])
        assert r.status_code not in (200, 201, 204) or bad_id in ("0", "-1"), (name, r.status_code)


def client_data(kind, challenge):
    raw = json.dumps({"type": kind, "challenge": challenge, "origin": ORIGIN["Origin"]})
    return bytes_to_base64url(raw.encode())


@pytest.mark.parametrize("kind", [*NASTY, "junk", "cbor"])
@pytest.mark.parametrize("flow", ["register", "login"])
def test_malformed_passkey_replies(world, flow, kind):
    """With a genuine challenge, so the reply gets as far as the signature check."""
    c, _, ids = world
    value = {**NASTY, "junk": "_____w", "cbor": "o2Nmb28"}[kind]
    cred = copy.deepcopy(CRED)
    if flow == "login":
        raw = secrets.token_bytes(32)
        with SessionLocal() as db:
            db.add(Credential(user_id=ids["user_id"], credential_id=raw, public_key=b"k"))
            db.commit()
        cred["id"] = cred["rawId"] = bytes_to_base64url(raw)
    for at in leaves(cred):
        limiter.reset()
        start = c.post(f"/api/auth/{flow}/options", headers=ORIGIN,
                       json={"username": "new.person", "display_name": "New"} if flow == "register" else None).json()
        cred["response"]["clientDataJSON"] = client_data(
            "webauthn.create" if flow == "register" else "webauthn.get", start["options"]["challenge"])
        body = json.dumps({"challenge_id": start["challenge_id"], "credential": replaced(cred, at, value)}).encode()
        r = c.post(f"/api/auth/{flow}/verify", content=body, headers={**ORIGIN, "Content-Type": "application/json"})
        assert r.status_code in (400, 401, 422), (at, r.status_code)
        assert "set-cookie" not in r.headers


def test_refusals_never_repeat_the_input(world):
    r = send(world, "POST", "/api/vault/invites/" + U + "/accept", content=b'{"mac": "my-secret-value"}')
    assert r.status_code == 422 and "my-secret-value" not in r.text
    assert r.json()["detail"][0]["msg"]  # the reason is still there for the screen to show


@pytest.mark.parametrize("bad", [" ", "a\u202eb", "a\x00b", "\u200b", "\u2066x", "\u200d"])
def test_names_that_could_deceive_are_refused(world, bad):
    r = send(world, "POST", "/api/auth/register/options", content=json.dumps({"username": "abc", "display_name": bad}))
    assert r.status_code == 422


@pytest.mark.parametrize("name", ["Asha Rao", "\u0915\u094d\u200d\u0937\u092e\u093e", "O'Neil-Smith Jr.", "Zo\u00eb \U0001f468\u200d\U0001f469"])
def test_ordinary_names_in_any_script_are_fine(world, name):
    r = send(world, "POST", "/api/auth/register/options", content=json.dumps({"username": "abc", "display_name": name}))
    assert r.status_code == 200


def test_nothing_was_damaged(world):
    c, token, ids = world
    limiter.reset()
    as_user(c, token)
    assert [v["id"] for v in c.get("/api/vault/vaults").json() if v["kind"] == "personal"] == [ids["vault_id"]]
    assert ids["item_id"] in [i["id"] for i in c.get(f"/api/vault/vaults/{ids['vault_id']}/items").json()]
