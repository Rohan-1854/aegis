"""One person can never read or change another's things.

Alice has one of everything. Bob is signed in, knows every one of her ids, and calls every route with
them. He must always be refused, and Alice's data must be the same afterwards.
"""
import json
import secrets
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.db import Base, Credential, SessionLocal, utcnow
from app.core.security import limiter
from app.main import app
from app.modules.alerts.models import AlertChannel, Notification
from app.modules.codeguard.models import CodeGuardRepo
from app.modules.sitescan.models import Site
from tests.conftest import ORIGIN
from tests.test_hostile_input import BODIES, key
from tests.test_vault_api import as_user, env
from tests.test_vault_emergency import grant
from tests.test_vault_family import family, invite, person
from tests.test_vault_files import last_chunk, upload
from tools.route_inventory import inventory

ROUTES = [r for r in inventory(app) if r.signed_in and "{" in r.path and "{prefix}" not in r.path]
# An invite link is a secret given to a person; whoever holds it may look at it and accept it.
BY_LINK = {"GET /api/vault/invites/{invite_id}", "POST /api/vault/invites/{invite_id}/accept",
           "GET /api/vault/emergency/invite/{gid}", "POST /api/vault/emergency/invite/{gid}/accept"}


def rows(tables):
    """Everything Alice owns, as stored."""
    with SessionLocal() as db:
        return {t: sorted(map(repr, db.execute(select(Base.metadata.tables[t])).all())) for t in tables}


TABLES = ("vaults", "vault_members", "vault_items", "vault_files", "vault_invites", "vault_emergency", "vault_unlock_methods",
          "vault_user_keys", "alert_channels", "notifications", "sites", "code_guard_repos", "credentials")


@pytest.fixture(scope="module")
def world():
    with TestClient(app) as c:
        limiter.reset()
        a_id, a = person(c, "alice")
        fam = family(c)
        personal = next(v["id"] for v in c.get("/api/vault/vaults").json() if v["kind"] == "personal")
        item = str(uuid.uuid4())
        assert c.post(f"/api/vault/vaults/{personal}/items", json={"id": item, "enc_key": env(), "data": env()},
                      headers=ORIGIN).status_code == 201
        file = upload(c, personal, item, [last_chunk()])
        assert c.post(f"/api/vault/vaults/{personal}/files/{file}/complete", headers=ORIGIN).status_code == 200
        inv, (gid, _) = invite(c, fam), grant(c)
        method = c.get("/api/vault/keys").json()["unlock_methods"][0]["id"]
        with SessionLocal() as db:
            made = [Credential(user_id=a_id, credential_id=secrets.token_bytes(32), public_key=b"k") for _ in range(2)]
            made += [Site(user_id=a_id, host="alice.example", verify_token=secrets.token_urlsafe(24)),
                     CodeGuardRepo(user_id=a_id, full_name="alice/app", challenge_digest="0" * 64, state="pending",
                                   challenge_expires_at=utcnow() + timedelta(days=1)),
                     AlertChannel(user_id=a_id, type="email", label="a@example.com", target={"email": "a@example.com"}),
                     Notification(user_id=a_id, kind="test", severity="low", title="t", body="b")]
            db.add_all(made)
            db.commit()
            cred, _, site, repo, channel, notice = (x.id for x in made)
        _, b = person(c, "bob")
        yield {"c": c, "a": a, "b": b, "notice": notice, "personal": personal, "family": fam, "item": item, "file": file,
               "ids": {"item_id": item, "file_id": file, "invite_id": inv, "gid": gid, "method_id": method, "index": "0",
                       "sid": site, "rid": repo, "cid": channel, "passkey_id": cred, "user_id": a_id}}


@pytest.mark.parametrize("vault", ["personal", "family"])
@pytest.mark.parametrize("route", [key(r) for r in ROUTES if key(r) not in BY_LINK])
def test_a_stranger_is_refused_everywhere(world, route, vault):
    if vault == "family" and "{vault_id}" not in route:
        pytest.skip("this route isn't about a vault")
    c, (method, path) = world["c"], route.split(" ")
    before = rows(TABLES)
    limiter.reset()
    as_user(c, world["b"])
    body = b"x" * 65564 if path.endswith("{index}") else json.dumps(BODIES.get(route)).encode()
    r = c.request(method, path.format_map({**world["ids"], "vault_id": world[vault]}), content=body,
                  headers={**ORIGIN, "Content-Type": "application/json"})
    # 400: a passkey confirmation that isn't his. 409: accepted only when nothing about her is said.
    assert r.status_code in (400, 403, 404), (r.status_code, r.text[:200])
    assert "alice" not in r.text.lower()
    assert rows(TABLES) == before


@pytest.mark.parametrize("route", sorted(BY_LINK))
def test_an_invite_link_reveals_only_a_name(world, route):
    if not route.startswith("GET"):
        pytest.skip("accepting is covered in test_vault_family.py and test_vault_emergency.py")
    limiter.reset()
    as_user(world["c"], world["b"])
    r = world["c"].get(route.split(" ")[1].format_map(world["ids"]))
    assert r.status_code == 200 and not {"enc_secret", "mac", "wrapped_vk", "username", "email"} & r.json().keys()


@pytest.mark.parametrize("route", [key(r) for r in inventory(app) if r.signed_in])
@pytest.mark.parametrize("session", ["none", "invented", "signed-out"])
def test_no_session_no_entry(world, route, session):
    c, (method, path) = world["c"], route.split(" ")
    limiter.reset()
    if session == "signed-out":
        _, token = person(c, "gone")
        assert c.post("/api/auth/logout", headers=ORIGIN).status_code == 200
        as_user(c, token)
    else:
        c.cookies.clear()
        if session == "invented":
            as_user(c, secrets.token_urlsafe(32))
    r = c.request(method, path.format_map({**world["ids"], "vault_id": world["personal"], "prefix": "ABCDE"}),
                  content=json.dumps(BODIES.get(route)).encode(), headers={**ORIGIN, "Content-Type": "application/json"})
    assert r.status_code == 401, (r.status_code, r.text[:200])


@pytest.mark.parametrize("origin", [None, "null", "https://evil.example", "http://localhost:3000.evil.example",
                                    "http://localhost:3001", "https://localhost:3000", "HTTP://LOCALHOST:3000 "])
@pytest.mark.parametrize("route", [key(r) for r in inventory(app) if r.writes])
def test_other_websites_cannot_make_changes(world, route, origin):
    """Alice is signed in and a page on another site sends the request."""
    c, (method, path) = world["c"], route.split(" ")
    as_user(c, world["a"])
    r = c.request(method, path.format_map({**world["ids"], "vault_id": world["family"]}),
                  headers={"Origin": origin} if origin else {})
    assert r.status_code == 403 and r.json() == {"detail": "Origin not allowed"}


def test_marking_alerts_read_touches_only_your_own(world):
    limiter.reset()
    as_user(world["c"], world["b"])
    assert world["c"].post("/api/alerts/read", json={"ids": [world["notice"]]}, headers=ORIGIN).json() == {"marked": 0}


def test_an_item_id_from_one_vault_does_not_work_through_another(world):
    """Bob's own vault in the address, Alice's item or file in the rest of it."""
    c = world["c"]
    limiter.reset()
    as_user(c, world["b"])
    mine = next(v["id"] for v in c.get("/api/vault/vaults").json() if v["kind"] == "personal")
    item, file = f"/api/vault/vaults/{mine}/items/{world['item']}", f"/api/vault/vaults/{mine}/files/{world['file']}"
    assert c.put(item, json={"version": 2, "data": env()}, headers=ORIGIN).status_code == 404
    assert c.delete(item, headers=ORIGIN).status_code == 404
    assert c.get(file + "/chunks/0").status_code == 404
    assert c.delete(file, headers=ORIGIN).status_code == 404
    assert c.post(file + "/complete", headers=ORIGIN).status_code == 404


def test_read_only_members_cannot_write(world):
    """No screen offers a read-only role yet; the server already treats any unknown role that way."""
    from app.modules.vault.models import VaultMember

    c = world["c"]
    limiter.reset()
    as_user(c, world["b"])
    vid = family(c)
    item = str(uuid.uuid4())
    base = f"/api/vault/vaults/{vid}/items"
    assert c.post(base, json={"id": item, "enc_key": env(), "data": env()}, headers=ORIGIN).status_code == 201
    with SessionLocal() as db:
        db.scalar(select(VaultMember).where(VaultMember.vault_id == vid)).role = "viewer"
        db.commit()
    before = rows(("vault_items",))
    # PostgreSQL's own rules don't count an unknown role as a member, so there the answer is 404.
    for r in (c.post(base, json={"id": str(uuid.uuid4()), "enc_key": env(), "data": env()}, headers=ORIGIN),
              c.put(f"{base}/{item}", json={"version": 2, "data": env()}, headers=ORIGIN),
              c.delete(f"{base}/{item}", headers=ORIGIN)):
        assert r.status_code in (403, 404)
    assert rows(("vault_items",)) == before
