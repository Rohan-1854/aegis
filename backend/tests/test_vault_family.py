"""Family vaults: invites, confirmation, roles, leaving, rotation, deletion."""
import uuid

import pytest

from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, b64, env, make_user, setup_body
from tests.test_vault_files import file_body, last_chunk, upload


def ecies():
    return env(48, epk=b64(32))


def person(client, name):
    uid, tok = make_user(name)
    as_user(client, tok)
    assert client.post("/api/vault/setup", json=setup_body(), headers=ORIGIN).status_code == 201
    return uid, tok


def family(client):
    vid = str(uuid.uuid4())
    r = client.post("/api/vault/family", json={"id": vid, "wrapped_vk": ecies(), "enc_name": env(), "enc_pin": env()}, headers=ORIGIN)
    assert r.status_code == 201, r.text
    return vid


def invite(client, vid, epoch=1):
    iid = str(uuid.uuid4())
    r = client.post(f"/api/vault/vaults/{vid}/invites", json={"id": iid, "enc_secret": env(), "epoch": epoch}, headers=ORIGIN)
    assert r.status_code == 201, r.text
    return iid


@pytest.fixture
def fam(client):
    """Alice owns a family vault with Bob as a confirmed member; Carol is an outsider."""
    a_id, a = person(client, "alice")
    vid = family(client)
    iid = invite(client, vid)
    b_id, b = person(client, "bob")
    assert client.post(f"/api/vault/invites/{iid}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 200
    as_user(client, a)
    assert client.post(f"/api/vault/vaults/{vid}/invites/{iid}/confirm",
                       json={"epoch": 1, "wrapped_vk": ecies(), "enc_pin": env()}, headers=ORIGIN).status_code == 201
    c_id, c = person(client, "carol")
    return {"c": client, "vid": vid, "a": a, "b": b, "carol": c, "a_id": a_id, "b_id": b_id, "c_id": c_id}


def test_invite_flow(client):
    a_id, a = person(client, "alice")
    vid = family(client)
    v = [x for x in client.get("/api/vault/vaults").json() if x["id"] == vid][0]
    assert v["kind"] == "family" and v["role"] == "owner" and v["key_epoch"] == 1 and v["enc_name"]

    iid = invite(client, vid)
    b_id, b = person(client, "bob")
    info = client.get(f"/api/vault/invites/{iid}").json()
    assert info["vault_id"] == vid and info["status"] == "pending" and info["inviter"] == "alice"
    assert "enc_secret" not in info  # the invitee never needs it
    mac = b64(32)
    assert client.post(f"/api/vault/invites/{iid}/accept", json={"mac": mac}, headers=ORIGIN).status_code == 200
    assert client.get(f"/api/vault/invites/{iid}").json()["status"] == "accepted_by_you"
    assert client.get(f"/api/vault/vaults/{vid}/items").status_code == 404  # not a member until confirmed

    _, c = person(client, "carol")
    assert client.post(f"/api/vault/invites/{iid}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 409  # one-time

    as_user(client, a)
    [inv] = client.get(f"/api/vault/vaults/{vid}/invites").json()
    assert inv["status"] == "accepted" and inv["mac"] == mac and inv["invitee"]["user_id"] == b_id and inv["invitee"]["public_key"]
    assert client.post(f"/api/vault/vaults/{vid}/invites/{iid}/confirm",
                       json={"epoch": 2, "wrapped_vk": ecies(), "enc_pin": env()}, headers=ORIGIN).status_code == 409  # stale epoch
    assert client.post(f"/api/vault/vaults/{vid}/invites/{iid}/confirm",
                       json={"epoch": 1, "wrapped_vk": ecies(), "enc_pin": env()}, headers=ORIGIN).status_code == 201
    assert client.get(f"/api/vault/vaults/{vid}/invites").json() == []
    members = client.get(f"/api/vault/vaults/{vid}/members").json()
    assert {(m["user_id"], m["role"]) for m in members} == {(a_id, "owner"), (b_id, "member")}
    assert all(m["enc_pin"] for m in members)

    as_user(client, b)
    pins = {m["user_id"]: m["enc_pin"] for m in client.get(f"/api/vault/vaults/{vid}/members").json()}
    assert pins[a_id] is None and pins[b_id]
    v = [x for x in client.get("/api/vault/vaults").json() if x["id"] == vid][0]
    assert v["role"] == "member" and v["member_count"] == 2 and v["owner_name"] == "alice"


def test_invite_rules(client):
    _, a = person(client, "alice")
    personal = client.get("/api/vault/vaults").json()[0]["id"]
    assert client.post(f"/api/vault/vaults/{personal}/invites", json={"id": str(uuid.uuid4()), "enc_secret": env(), "epoch": 1},
                       headers=ORIGIN).status_code == 409  # personal vaults can't be shared
    vid = family(client)
    iid = invite(client, vid)
    assert client.post(f"/api/vault/invites/{iid}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 409  # own invite
    assert client.post(f"/api/vault/invites/{iid}/accept", json={"mac": b64(16)}, headers=ORIGIN).status_code == 422  # bad MAC size

    uid, tok = make_user("novault")  # no vault set up => no public key to share to
    as_user(client, tok)
    assert client.post(f"/api/vault/invites/{iid}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 409
    assert client.post(f"/api/vault/invites/{uuid.uuid4()}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 404

    as_user(client, a)
    assert client.delete(f"/api/vault/vaults/{vid}/invites/{iid}", headers=ORIGIN).status_code == 204
    as_user(client, tok)
    assert client.get(f"/api/vault/invites/{iid}").status_code == 404


def test_expired_invite(client, monkeypatch):
    from app.modules.vault import family as fam_mod
    from datetime import timedelta
    person(client, "alice")
    vid = family(client)
    monkeypatch.setattr(fam_mod, "INVITE_TTL", timedelta(seconds=-1))
    iid = invite(client, vid)
    person(client, "bob")
    assert client.get(f"/api/vault/invites/{iid}").json()["expired"] is True
    assert client.post(f"/api/vault/invites/{iid}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 410


def test_only_owner_manages(fam):
    c, vid = fam["c"], fam["vid"]
    as_user(c, fam["b"])  # member
    assert c.get(f"/api/vault/vaults/{vid}/members").status_code == 200
    assert c.post(f"/api/vault/vaults/{vid}/invites", json={"id": str(uuid.uuid4()), "enc_secret": env(), "epoch": 1}, headers=ORIGIN).status_code == 403
    assert c.get(f"/api/vault/vaults/{vid}/invites").status_code == 403
    assert c.delete(f"/api/vault/vaults/{vid}", headers=ORIGIN).status_code == 403
    assert c.post(f"/api/vault/vaults/{vid}/rotate", json={"epoch": 2, "members": [], "items": [], "files": []}, headers=ORIGIN).status_code == 403
    # members can add items at the current epoch, not with an old key
    assert c.post(f"/api/vault/vaults/{vid}/items", json={"id": str(uuid.uuid4()), "enc_key": env(48), "data": env(), "epoch": 1}, headers=ORIGIN).status_code == 201
    as_user(c, fam["carol"])  # outsider
    for url in (f"/api/vault/vaults/{vid}/members", f"/api/vault/vaults/{vid}/invites", f"/api/vault/vaults/{vid}/items"):
        assert c.get(url).status_code == 404, url
    assert c.delete(f"/api/vault/vaults/{vid}", headers=ORIGIN).status_code == 404
    assert c.delete(f"/api/vault/vaults/{vid}/members/me", headers=ORIGIN).status_code == 404


def rotation(c, vid, remove=None, epoch=2):
    members = [m["user_id"] for m in c.get(f"/api/vault/vaults/{vid}/members").json() if m["user_id"] != remove]
    items = c.get(f"/api/vault/vaults/{vid}/items").json()
    files = c.get(f"/api/vault/vaults/{vid}/files").json()
    return {"epoch": epoch, "remove_user_id": remove, "enc_name": env(),
            "members": [{"user_id": u, "wrapped_vk": ecies(), "enc_pin": env()} for u in members],
            "items": [{"id": i["id"], "version": i["version"] + 1, "enc_key": env(48), "data": env()} for i in items],
            "files": [{"id": f["id"], "enc_key": env(48)} for f in files]}


def test_remove_member_rotates_everything(fam):
    c, vid = fam["c"], fam["vid"]
    as_user(c, fam["a"])
    iid = str(uuid.uuid4())
    c.post(f"/api/vault/vaults/{vid}/items", json={"id": iid, "enc_key": env(48), "data": env(), "epoch": 1}, headers=ORIGIN)
    fid = upload(c, vid, iid, [last_chunk()])
    c.post(f"/api/vault/vaults/{vid}/files/{fid}/complete", headers=ORIGIN)
    pending = invite(c, vid)

    body = rotation(c, vid, remove=fam["b_id"])
    assert c.post(f"/api/vault/vaults/{vid}/rotate", json=body, headers=ORIGIN).status_code == 409
    assert c.delete(f"/api/vault/vaults/{vid}/members/{fam['b_id']}", headers=ORIGIN).status_code == 204
    body = rotation(c, vid)
    # every variation of an incomplete re-key is refused
    for bad in (
        {**body, "epoch": 3},
        {**body, "items": body["items"][:-1]},
        {**body, "items": [{**body["items"][0], "version": 1}]},
        {**body, "files": []},
        {**body, "members": body["members"] + [{"user_id": fam["b_id"], "wrapped_vk": ecies(), "enc_pin": env()}]},
        {**body, "members": []},
        {**body, "remove_user_id": fam["a_id"]},  # can't remove the owner
        {**body, "remove_user_id": fam["c_id"]},  # not a member
    ):
        assert c.post(f"/api/vault/vaults/{vid}/rotate", json=bad, headers=ORIGIN).status_code in (404, 409), bad

    r = c.post(f"/api/vault/vaults/{vid}/rotate", json=body, headers=ORIGIN)
    assert r.status_code == 200 and r.json()["epoch"] == 2
    v = [x for x in c.get("/api/vault/vaults").json() if x["id"] == vid][0]
    assert v["key_epoch"] == 2 and v["member_count"] == 1 and v["wrapped_vk"] == body["members"][0]["wrapped_vk"]
    assert c.get(f"/api/vault/vaults/{vid}/items").json()[0]["version"] == 2
    assert c.get(f"/api/vault/vaults/{vid}/files").json()[0]["enc_key"] == body["files"][0]["enc_key"]
    assert c.get(f"/api/vault/vaults/{vid}/invites").json() == []  # old invites die with the old key
    assert pending
    # writes with the old key epoch are refused
    assert c.post(f"/api/vault/vaults/{vid}/items", json={"id": str(uuid.uuid4()), "enc_key": env(48), "data": env(), "epoch": 1}, headers=ORIGIN).status_code == 409
    assert c.post(f"/api/vault/vaults/{vid}/rotate", json=body, headers=ORIGIN).status_code == 409  # replay

    as_user(c, fam["b"])
    assert c.get(f"/api/vault/vaults/{vid}/items").status_code == 404
    assert all(x["id"] != vid for x in c.get("/api/vault/vaults").json())


def test_revoke_immediately_denies_each_route_and_freezes_all_writers(fam):
    c, vid = fam["c"], fam["vid"]
    base = f"/api/vault/vaults/{vid}"
    as_user(c, fam["a"])
    pending = invite(c, vid)
    joining = invite(c, vid)
    as_user(c, fam["carol"])
    assert c.post(f"/api/vault/invites/{joining}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 200
    as_user(c, fam["a"])
    confirm = {"epoch": 1, "wrapped_vk": ecies(), "enc_pin": env()}
    assert c.post(f"{base}/invites/{joining}/confirm", json=confirm, headers=ORIGIN).status_code == 201
    item = {"id": str(uuid.uuid4()), "enc_key": env(48), "data": env(), "epoch": 1}
    assert c.post(base + "/items", json=item, headers=ORIGIN).status_code == 201
    iid = item["id"]
    chunk = last_chunk()
    fid = upload(c, vid, iid, [chunk])
    member = f"/members/{fam['b_id']}"
    assert c.delete(base + member, headers=ORIGIN).status_code == 204
    assert c.delete(base + member, headers=ORIGIN).status_code == 404
    assert c.delete(base + "/members/" + fam["a_id"], headers=ORIGIN).status_code == 404
    writes = [
        ("POST", "/items", {"json": {**item, "id": str(uuid.uuid4())}}),
        ("PUT", f"/items/{iid}", {"json": {"version": 2, "data": env()}}),
        ("DELETE", f"/items/{iid}", {}),
        ("POST", f"/items/{iid}/files", {"json": file_body([chunk])}),
        ("PUT", f"/files/{fid}/chunks/0", {"content": chunk}),
        ("POST", f"/files/{fid}/complete", {}),
        ("DELETE", f"/files/{fid}", {}),
    ]
    admin = [
        ("POST", "/invites", {"json": {"id": str(uuid.uuid4()), "enc_secret": env(), "epoch": 1}}),
        ("DELETE", f"/invites/{pending}", {}),
        ("POST", f"/invites/{pending}/confirm", {"json": confirm}),
        ("DELETE", "", {}),
    ]
    body = rotation(c, vid)
    for token in (fam["a"], fam["carol"], fam["b"]):
        as_user(c, token)
        removed = token == fam["b"]
        for method, path, args in writes + (admin if token != fam["carol"] else []):
            result = c.request(method, base + path, headers=ORIGIN, **args)
            assert result.status_code == (404 if removed else 409), (path, result.text)
        assert c.get(base + "/items").status_code == (404 if removed else 200)
    for path in ("/members", "/invites", "/usage", "/files", f"/files/{fid}/chunks/0"):
        assert c.get(base + path).status_code == 404
    for path in ("/members/me", member):
        assert c.delete(base + path, headers=ORIGIN).status_code == 404
    assert c.post(base + "/rotate", json=body, headers=ORIGIN).status_code == 404
    assert c.get(f"/api/vault/invites/{pending}").status_code == 404
    assert c.post(f"/api/vault/invites/{pending}/accept", json={"mac": b64(32)}, headers=ORIGIN).status_code == 404
    assert c.get("/api/vault/keys").status_code == 200
    assert all(v["id"] != vid for v in c.get("/api/vault/vaults").json())
    as_user(c, fam["a"])
    assert next(v for v in c.get("/api/vault/vaults").json() if v["id"] == vid)["unfinished_uploads"] == [fid]
    assert c.post(base + "/rotate", json=body, headers=ORIGIN).status_code == 200
    as_user(c, fam["carol"])
    assert c.post(base + "/items", json={**item, "id": str(uuid.uuid4())}, headers=ORIGIN).status_code == 409


def test_explicit_recovery_requires_exact_partition_and_snapshot(fam):
    c, vid = fam["c"], fam["vid"]
    base = f"/api/vault/vaults/{vid}"
    as_user(c, fam["a"])
    iid = str(uuid.uuid4())
    assert c.post(base + "/items", json={"id": iid, "enc_key": env(48), "data": env()}, headers=ORIGIN).status_code == 201
    fid = upload(c, vid, iid, [last_chunk()])
    assert c.post(f"{base}/files/{fid}/complete", headers=ORIGIN).status_code == 200
    assert c.delete(base + "/members/" + fam["b_id"], headers=ORIGIN).status_code == 204
    normal = rotation(c, vid)
    lost = {"id": iid, "version": 1}
    file = {"id": fid, "item_id": iid}
    proposal = {**normal, "items": [], "files": [], "drop_items": [lost], "drop_files": [file]}
    for mismatch in ({"drop_items": [lost, lost]}, {"drop_items": [{**lost, "version": 2}]},
                     {"drop_files": []}, {"drop_files": [{**file, "item_id": str(uuid.uuid4())}]},
                     {"items": normal["items"]}, {"files": normal["files"], "drop_files": []},
                     {"drop_items": [{**lost, "id": str(uuid.uuid4())}]}):
        assert c.post(base + "/rotate", json={**proposal, **mismatch}, headers=ORIGIN).status_code == 409
    assert rotation(c, vid)["items"][0]["id"] == iid
    assert c.get(base + "/files").json()[0]["id"] == fid
    assert c.post(base + "/rotate", json=proposal, headers=ORIGIN).status_code == 200
    assert c.get(base + "/items").json() == c.get(base + "/files").json() == []


@pytest.mark.parametrize("leave", [True, False])
@pytest.mark.parametrize("failure", ["exhausted", "connection", "oom"])
def test_family_containment_during_budget_failure(fam, monkeypatch, leave, failure):
    from redis.exceptions import ConnectionError, OutOfMemoryError

    from app.core import security

    def refuse(*args, **kwargs):
        if failure == "exhausted":
            return 60
        raise (ConnectionError if failure == "connection" else OutOfMemoryError)()

    c, vid = fam["c"], fam["vid"]
    as_user(c, fam["b"] if leave else fam["a"])
    monkeypatch.setattr(security.limiter, "retry_after", refuse)
    assert c.post("/api/alerts/read", json={}, headers=ORIGIN).status_code == (429 if failure == "exhausted" else 503)
    target = "me" if leave else fam["b_id"]
    assert c.delete(f"/api/vault/vaults/{vid}/members/{target}", headers=ORIGIN).status_code == 204


def test_leave_flags_rotation(fam):
    c, vid = fam["c"], fam["vid"]
    as_user(c, fam["b"])
    assert c.delete(f"/api/vault/vaults/{vid}/members/me", headers=ORIGIN).status_code == 204
    assert c.get(f"/api/vault/vaults/{vid}/items").status_code == 404
    as_user(c, fam["a"])
    assert c.delete(f"/api/vault/vaults/{vid}/members/me", headers=ORIGIN).status_code == 409  # owner can't leave
    v = [x for x in c.get("/api/vault/vaults").json() if x["id"] == vid][0]
    assert v["needs_rotation"] is True
    assert c.post(f"/api/vault/vaults/{vid}/rotate", json=rotation(c, vid), headers=ORIGIN).status_code == 200
    v = [x for x in c.get("/api/vault/vaults").json() if x["id"] == vid][0]
    assert v["needs_rotation"] is False and v["key_epoch"] == 2


def test_delete_family_vault(fam, tmp_path):
    from pathlib import Path
    from app.core.config import get_settings
    c, vid = fam["c"], fam["vid"]
    as_user(c, fam["a"])
    iid = str(uuid.uuid4())
    c.post(f"/api/vault/vaults/{vid}/items", json={"id": iid, "enc_key": env(48), "data": env(), "epoch": 1}, headers=ORIGIN)
    fid = upload(c, vid, iid, [last_chunk()])
    personal = [x["id"] for x in c.get("/api/vault/vaults").json() if x["kind"] == "personal"][0]
    assert c.delete(f"/api/vault/vaults/{personal}", headers=ORIGIN).status_code == 409  # never the personal vault
    assert c.delete(f"/api/vault/vaults/{vid}", headers=ORIGIN).status_code == 204
    assert all(x["id"] != vid for x in c.get("/api/vault/vaults").json())
    assert not (Path(get_settings().storage_dir) / vid / fid).exists()
    as_user(c, fam["b"])
    assert all(x["id"] != vid for x in c.get("/api/vault/vaults").json())


def test_family_vault_limit(client):
    person(client, "alice")
    for _ in range(5):
        family(client)
    r = client.post("/api/vault/family", json={"id": str(uuid.uuid4()), "wrapped_vk": ecies(), "enc_name": env(), "enc_pin": env()}, headers=ORIGIN)
    assert r.status_code == 409
