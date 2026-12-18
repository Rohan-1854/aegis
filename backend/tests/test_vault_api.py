import base64
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import get_settings
from app.core.db import SessionLocal, User, WebSession
from app.core.security import _hash_token
from tests.conftest import ORIGIN


def b64(n: int) -> str:
    return base64.urlsafe_b64encode(os.urandom(n)).rstrip(b"=").decode()


def env(ct_bytes=48, **extra):
    return {"v": 1, "iv": b64(12), "ct": b64(ct_bytes), **extra}


def make_user(name: str) -> tuple[str, str]:
    """Create a user + session directly in the DB; returns (user_id, cookie token)."""
    db = SessionLocal()
    try:
        u = User(username=f"{name}{secrets.token_hex(3)}", display_name=name, webauthn_user_handle=os.urandom(32))
        db.add(u)
        db.commit()
        token = secrets.token_urlsafe(32)
        db.add(WebSession(token_hash=_hash_token(token), user_id=u.id,
                          expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
        db.commit()
        return u.id, token
    finally:
        db.close()


def setup_body(vault_id=None):
    return {
        "public_key": b64(32),
        "enc_private_key": env(64),
        "recovery": {"salt": b64(16), "wrapped_uk": env(48)},
        "personal_vault": {"id": vault_id or str(uuid.uuid4()), "wrapped_vk": env(48, epk=b64(32))},
    }


@pytest.fixture
def alice(client):
    _, tok = make_user("alice")
    client.cookies.set(get_settings().cookie_name, tok)
    return client


def as_user(client, token):
    client.cookies.set(get_settings().cookie_name, token)


def test_requires_login(client):
    assert client.get("/api/vault/keys").status_code == 401
    assert client.post("/api/vault/setup", json=setup_body(), headers=ORIGIN).status_code == 401


def test_setup_then_keys_then_items(alice):
    assert alice.get("/api/vault/keys").json()["set_up"] is False
    body = setup_body()
    assert alice.post("/api/vault/setup", json=body, headers=ORIGIN).status_code == 201
    assert alice.post("/api/vault/setup", json=setup_body(), headers=ORIGIN).status_code == 409  # only once

    keys = alice.get("/api/vault/keys").json()
    assert keys["set_up"] and keys["public_key"] == body["public_key"]
    assert [m["type"] for m in keys["unlock_methods"]] == ["recovery"]

    vaults = alice.get("/api/vault/vaults").json()
    vid = body["personal_vault"]["id"]
    assert vaults[0]["id"] == vid and vaults[0]["role"] == "owner"

    iid = str(uuid.uuid4())
    r = alice.post(f"/api/vault/vaults/{vid}/items", json={"id": iid, "enc_key": env(48), "data": env(1040)}, headers=ORIGIN)
    assert r.status_code == 201 and r.json()["version"] == 1
    assert alice.post(f"/api/vault/vaults/{vid}/items", json={"id": iid, "enc_key": env(48), "data": env(1040)}, headers=ORIGIN).status_code == 409

    # version must be exactly current + 1
    assert alice.put(f"/api/vault/vaults/{vid}/items/{iid}", json={"version": 3, "data": env()}, headers=ORIGIN).status_code == 409
    assert alice.put(f"/api/vault/vaults/{vid}/items/{iid}", json={"version": 2, "data": env()}, headers=ORIGIN).status_code == 200
    assert alice.put(f"/api/vault/vaults/{vid}/items/{iid}", json={"version": 2, "data": env()}, headers=ORIGIN).status_code == 409

    assert len(alice.get(f"/api/vault/vaults/{vid}/items").json()) == 1
    assert alice.delete(f"/api/vault/vaults/{vid}/items/{iid}", headers=ORIGIN).status_code == 204
    assert alice.get(f"/api/vault/vaults/{vid}/items").json() == []


def test_other_users_cannot_touch_my_vault(client):
    _, alice_tok = make_user("alice")
    _, bob_tok = make_user("bob")
    as_user(client, alice_tok)
    body = setup_body()
    vid = body["personal_vault"]["id"]
    client.post("/api/vault/setup", json=body, headers=ORIGIN)
    iid = str(uuid.uuid4())
    client.post(f"/api/vault/vaults/{vid}/items", json={"id": iid, "enc_key": env(48), "data": env()}, headers=ORIGIN)

    as_user(client, bob_tok)
    assert client.get(f"/api/vault/vaults/{vid}/items").status_code == 404  # 404, not 403: no existence leak
    assert client.post(f"/api/vault/vaults/{vid}/items", json={"id": str(uuid.uuid4()), "enc_key": env(48), "data": env()}, headers=ORIGIN).status_code == 404
    assert client.put(f"/api/vault/vaults/{vid}/items/{iid}", json={"version": 2, "data": env()}, headers=ORIGIN).status_code == 404
    assert client.delete(f"/api/vault/vaults/{vid}/items/{iid}", headers=ORIGIN).status_code == 404
    assert client.get("/api/vault/vaults").json() == []

    # Bob sets up his own vault and tries to address Alice's item through it.
    bob_body = setup_body()
    client.post("/api/vault/setup", json=bob_body, headers=ORIGIN)
    bvid = bob_body["personal_vault"]["id"]
    assert client.put(f"/api/vault/vaults/{bvid}/items/{iid}", json={"version": 2, "data": env()}, headers=ORIGIN).status_code == 404
    assert client.delete(f"/api/vault/vaults/{bvid}/items/{iid}", headers=ORIGIN).status_code == 404
    # Bob can't claim Alice's vault id for his own vault.
    assert client.post("/api/vault/setup", json=setup_body(vid), headers=ORIGIN).status_code == 409


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(public_key=b64(31)),                                    # wrong key length
    lambda b: b["enc_private_key"].update(iv=b64(16)),                          # wrong IV length
    lambda b: b["enc_private_key"].update(v=2),                                 # unknown format version
    lambda b: b["enc_private_key"].update(ct="not base64!"),                    # not base64url
    lambda b: b["enc_private_key"].update(plaintext="oops"),                    # unexpected field
    lambda b: b["personal_vault"].update(id="../../etc"),                       # not a uuid
    lambda b: b["personal_vault"]["wrapped_vk"].pop("epk"),                     # missing ephemeral key
])
def test_setup_rejects_malformed_envelopes(alice, mutate):
    body = setup_body()
    mutate(body)
    assert alice.post("/api/vault/setup", json=body, headers=ORIGIN).status_code == 422


def test_item_size_limit(alice):
    body = setup_body()
    alice.post("/api/vault/setup", json=body, headers=ORIGIN)
    vid = body["personal_vault"]["id"]
    big = {"v": 1, "iv": b64(12), "ct": "A" * (96 * 1024 + 1)}
    r = alice.post(f"/api/vault/vaults/{vid}/items", json={"id": str(uuid.uuid4()), "enc_key": env(48), "data": big}, headers=ORIGIN)
    assert r.status_code == 422


def test_vault_actions_are_audited_without_content(alice):
    body = setup_body()
    alice.post("/api/vault/setup", json=body, headers=ORIGIN)
    alice.get("/api/vault/keys")
    acts = alice.get("/api/audit/me").json()
    assert {"vault.setup", "vault.keys_fetched"} <= {a["action"] for a in acts}


# ------------------------------------------------------------------ passkey (PRF) unlock methods
def add_credential(user_id: str) -> str:
    from app.core.db import Credential

    raw = os.urandom(32)
    db = SessionLocal()
    try:
        db.add(Credential(user_id=user_id, credential_id=raw, public_key=os.urandom(77), sign_count=0))
        db.commit()
    finally:
        db.close()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def prf_body(cred_id: str):
    return {"credential_id": cred_id, "salt": b64(16), "wrapped_uk": env(48)}


def test_prf_method_lifecycle(client):
    uid, tok = make_user("carol")
    as_user(client, tok)
    cred = add_credential(uid)
    # needs a vault first
    assert client.post("/api/vault/unlock-methods/prf", json=prf_body(cred), headers=ORIGIN).status_code == 409
    client.post("/api/vault/setup", json=setup_body(), headers=ORIGIN)

    assert client.post("/api/vault/unlock-methods/prf", json=prf_body(cred), headers=ORIGIN).status_code == 201
    # re-enrolling the same passkey replaces, never duplicates
    assert client.post("/api/vault/unlock-methods/prf", json=prf_body(cred), headers=ORIGIN).status_code == 201
    methods = client.get("/api/vault/keys").json()["unlock_methods"]
    prf = [m for m in methods if m["type"] == "prf"]
    assert len(prf) == 1 and prf[0]["credential_id"] == cred

    recovery = next(m for m in methods if m["type"] == "recovery")
    assert client.delete(f"/api/vault/unlock-methods/{recovery['id']}", headers=ORIGIN).status_code == 409
    assert client.delete(f"/api/vault/unlock-methods/{prf[0]['id']}", headers=ORIGIN).status_code == 204
    assert [m["type"] for m in client.get("/api/vault/keys").json()["unlock_methods"]] == ["recovery"]


def test_cannot_enrol_someone_elses_passkey(client):
    victim_id, _ = make_user("victim")
    victim_cred = add_credential(victim_id)
    uid, tok = make_user("mallory")
    as_user(client, tok)
    client.post("/api/vault/setup", json=setup_body(), headers=ORIGIN)
    assert client.post("/api/vault/unlock-methods/prf", json=prf_body(victim_cred), headers=ORIGIN).status_code == 404
    assert client.post("/api/vault/unlock-methods/prf", json=prf_body(b64(32)), headers=ORIGIN).status_code == 404


def test_cannot_delete_other_users_methods(client):
    uid, tok = make_user("dave")
    as_user(client, tok)
    client.post("/api/vault/setup", json=setup_body(), headers=ORIGIN)
    cred = add_credential(uid)
    client.post("/api/vault/unlock-methods/prf", json=prf_body(cred), headers=ORIGIN)
    mid = next(m["id"] for m in client.get("/api/vault/keys").json()["unlock_methods"] if m["type"] == "prf")
    _, other = make_user("eve")
    as_user(client, other)
    assert client.delete(f"/api/vault/unlock-methods/{mid}", headers=ORIGIN).status_code == 404
