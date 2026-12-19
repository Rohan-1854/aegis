"""Emergency access, breach relay, vault health and Security Score."""
import uuid
from datetime import timedelta

import pytest

from app.core.db import SessionLocal, utcnow
from app.modules.vault.models import EmergencyGrant
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, b64, env
from tests.test_vault_family import ecies, person
from tests.test_vault_files import last_chunk, upload


def grant(client, wait=48):
    gid = str(uuid.uuid4())
    r = client.post("/api/vault/emergency", json={"id": gid, "enc_secret": env(), "wait_hours": wait}, headers=ORIGIN)
    assert r.status_code == 201, r.text
    return gid, r.json()["vault_id"]


def backdate(gid, hours):
    db = SessionLocal()
    g = db.get(EmergencyGrant, gid)
    g.requested_at = utcnow() - timedelta(hours=hours)
    db.commit()
    db.close()


@pytest.fixture
def em(client):
    """Alice made Bob her active emergency contact; her vault has an item with a file."""
    a_id, a = person(client, "alice")
    vid = [v["id"] for v in client.get("/api/vault/vaults").json() if v["kind"] == "personal"][0]
    iid = str(uuid.uuid4())
    client.post(f"/api/vault/vaults/{vid}/items", json={"id": iid, "enc_key": env(48), "data": env()}, headers=ORIGIN)
    fid = upload(client, vid, iid, [last_chunk()])
    client.post(f"/api/vault/vaults/{vid}/files/{fid}/complete", headers=ORIGIN)
    gid, _ = grant(client)
    b_id, b = person(client, "bob")
    assert client.post(f"/api/vault/emergency/invite/{gid}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 200
    as_user(client, a)
    [g] = client.get("/api/vault/emergency/mine").json()
    assert g["status"] == "accepted" and g["contact"]["user_id"] == b_id and g["contact"]["public_key"] and g["mac"]
    assert client.post(f"/api/vault/emergency/{gid}/confirm", json={"wrapped_vk": ecies()}, headers=ORIGIN).status_code == 200
    _, c = person(client, "carol")
    return {"c": client, "a": a, "b": b, "carol": c, "gid": gid, "vid": vid, "fid": fid}


def test_wait_then_release(em):
    c, gid = em["c"], em["gid"]
    as_user(c, em["b"])
    [t] = c.get("/api/vault/emergency/trusted").json()
    assert t["status"] == "active" and t["wrapped_vk"] is None and t["vault_id"] is None  # withheld
    assert c.get(f"/api/vault/emergency/{gid}/items").status_code == 403
    r = c.post(f"/api/vault/emergency/{gid}/request", headers=ORIGIN)
    assert r.status_code == 200 and r.json()["release_at"]
    [t] = c.get("/api/vault/emergency/trusted").json()
    assert t["status"] == "requested" and t["wrapped_vk"] is None
    assert c.get(f"/api/vault/emergency/{gid}/items").status_code == 403  # still waiting

    as_user(c, em["a"])
    [al] = c.get("/api/vault/emergency/alerts").json()
    assert al["contact"] == "bob" and al["released"] is False
    assert any(x["action"] == "vault.emergency_requested" for x in c.get("/api/audit/me").json())  # owner is told

    backdate(gid, 49)
    as_user(c, em["b"])
    [t] = c.get("/api/vault/emergency/trusted").json()
    assert t["status"] == "released" and t["wrapped_vk"] and t["vault_id"] == em["vid"]
    assert len(c.get(f"/api/vault/emergency/{gid}/items").json()) == 1
    [f] = c.get(f"/api/vault/emergency/{gid}/files").json()
    assert c.get(f"/api/vault/emergency/{gid}/files/{f['id']}/chunks/0").status_code == 200
    # read-only: no membership in the owner's vault
    assert c.post(f"/api/vault/vaults/{em['vid']}/items", json={"id": str(uuid.uuid4()), "enc_key": env(48), "data": env()}, headers=ORIGIN).status_code == 404

    as_user(c, em["a"])  # owner revokes after release: access ends
    assert c.delete(f"/api/vault/emergency/{gid}", headers=ORIGIN).status_code == 204
    as_user(c, em["b"])
    assert c.get(f"/api/vault/emergency/{gid}/items").status_code == 404


def test_owner_can_deny(em):
    c, gid = em["c"], em["gid"]
    as_user(c, em["b"])
    c.post(f"/api/vault/emergency/{gid}/request", headers=ORIGIN)
    as_user(c, em["b"])
    assert c.post(f"/api/vault/emergency/{gid}/deny", headers=ORIGIN).status_code == 404  # only the owner
    as_user(c, em["a"])
    assert c.post(f"/api/vault/emergency/{gid}/deny", headers=ORIGIN).status_code == 200
    backdate(gid, 100)  # no stale timer survives a denial
    as_user(c, em["b"])
    [t] = c.get("/api/vault/emergency/trusted").json()
    assert t["status"] == "active" and t["wrapped_vk"] is None


def test_outsiders_and_wrong_roles(em):
    c, gid = em["c"], em["gid"]
    as_user(c, em["carol"])
    for url in (f"/api/vault/emergency/{gid}/items", f"/api/vault/emergency/{gid}/files"):
        assert c.get(url).status_code == 404
    assert c.post(f"/api/vault/emergency/{gid}/request", headers=ORIGIN).status_code == 404
    assert c.post(f"/api/vault/emergency/{gid}/deny", headers=ORIGIN).status_code == 404
    assert c.delete(f"/api/vault/emergency/{gid}", headers=ORIGIN).status_code == 404
    assert c.post(f"/api/vault/emergency/{gid}/confirm", json={"wrapped_vk": ecies()}, headers=ORIGIN).status_code == 404
    assert c.get("/api/vault/emergency/trusted").json() == []
    assert c.get(f"/api/vault/emergency/invite/{gid}").status_code == 404
    assert c.post(f"/api/vault/emergency/invite/{gid}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 409  # used
    as_user(c, em["b"])  # the contact can't act as owner
    assert c.post(f"/api/vault/emergency/{gid}/confirm", json={"wrapped_vk": ecies()}, headers=ORIGIN).status_code == 404
    assert c.get("/api/vault/emergency/mine").json() == []


def test_invite_rules(client):
    _, a = person(client, "alice")
    for w in (23, 169):
        assert client.post("/api/vault/emergency", json={"id": str(uuid.uuid4()), "enc_secret": env(), "wait_hours": w}, headers=ORIGIN).status_code == 422
    gid, _ = grant(client, 24)
    assert client.post(f"/api/vault/emergency/invite/{gid}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 409  # self
    grant(client)
    grant(client)
    assert client.post("/api/vault/emergency", json={"id": str(uuid.uuid4()), "enc_secret": env()}, headers=ORIGIN).status_code == 409  # max 3
    person(client, "bob")
    info = client.get(f"/api/vault/emergency/invite/{gid}").json()
    assert info["owner"] == "alice" and info["wait_hours"] == 24 and "enc_secret" not in info
    as_user(client, a)
    assert client.post(f"/api/vault/emergency/{gid}/confirm", json={"wrapped_vk": ecies()}, headers=ORIGIN).status_code == 409  # not accepted yet


def test_breach_relay_validates_and_degrades(client):
    person(client, "alice")
    assert client.get("/api/vault/breach/abcde").status_code == 422   # lowercase
    assert client.get("/api/vault/breach/ABCDEF").status_code == 422  # too long
    assert client.get("/api/vault/breach/ABCDE").status_code == 503   # scanner disabled in tests


def test_health_and_score(client):
    person(client, "alice")
    s = client.get("/api/score").json()
    assert s["max"] == 100 and s["score"] == 10  # test users have no passkey; vault set up = 10
    body = {"score": 80, "total": 10, "weak": 1, "reused": 2, "breached": 0, "expiring": 0, "breach_checked": True}
    assert client.put("/api/vault/health", json=body, headers=ORIGIN).status_code == 200
    assert client.put("/api/vault/health", json={**body, "score": 101}, headers=ORIGIN).status_code == 422
    assert client.put("/api/vault/health", json={**body, "item_titles": ["x"]}, headers=ORIGIN).status_code == 422  # numbers only
    assert client.get("/api/vault/health").json()["reused"] == 2
    s2 = client.get("/api/score").json()
    health = next(p for p in s2["parts"] if p["id"] == "health")
    assert health["points"] == 44 and "2 reused" in health["tip"]
