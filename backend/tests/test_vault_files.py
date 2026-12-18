"""Encrypted file attachments: layout checks, access control, quota, cleanup."""
import os
import uuid
from pathlib import Path

import pytest

from app.core.config import get_settings
from app.modules.vault import storage
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, env, make_user, setup_body

MB = 1024 * 1024
FULL = storage.MAX_CHUNK_BYTES


def last_chunk(buckets=1) -> bytes:
    return os.urandom(storage.CHUNK_OVERHEAD + buckets * storage.PAD_BUCKET)


def new_vault(client):
    body = setup_body()
    assert client.post("/api/vault/setup", json=body, headers=ORIGIN).status_code == 201
    vid = body["personal_vault"]["id"]
    iid = str(uuid.uuid4())
    assert client.post(f"/api/vault/vaults/{vid}/items", json={"id": iid, "enc_key": env(48), "data": env()}, headers=ORIGIN).status_code == 201
    return vid, iid


def file_body(chunks: list[bytes], fid=None):
    return {"id": fid or str(uuid.uuid4()), "enc_key": env(48), "enc_meta": env(1040),
            "chunk_count": len(chunks), "total_bytes": sum(map(len, chunks))}


def upload(client, vid, iid, chunks, fid=None):
    body = file_body(chunks, fid)
    r = client.post(f"/api/vault/vaults/{vid}/items/{iid}/files", json=body, headers=ORIGIN)
    assert r.status_code == 201, r.text
    for i, c in enumerate(chunks):
        r = client.put(f"/api/vault/vaults/{vid}/files/{body['id']}/chunks/{i}", content=c,
                       headers={**ORIGIN, "Content-Type": "application/octet-stream"})
        assert r.status_code == 204, r.text
    return body["id"]


@pytest.fixture
def alice(client):
    _, tok = make_user("alice")
    as_user(client, tok)
    return client


def test_upload_download_delete(alice):
    vid, iid = new_vault(alice)
    chunks = [os.urandom(FULL), last_chunk(3)]
    fid = upload(alice, vid, iid, chunks)

    assert alice.get(f"/api/vault/vaults/{vid}/files").json() == []  # not listed until complete
    assert alice.get(f"/api/vault/vaults/{vid}/files/{fid}/chunks/0").status_code == 404
    r = alice.post(f"/api/vault/vaults/{vid}/files/{fid}/complete", headers=ORIGIN)
    assert r.status_code == 200 and r.json()["item_id"] == iid

    files = alice.get(f"/api/vault/vaults/{vid}/files").json()
    assert [f["id"] for f in files] == [fid]
    for i, c in enumerate(chunks):
        r = alice.get(f"/api/vault/vaults/{vid}/files/{fid}/chunks/{i}")
        assert r.content == c
        assert r.headers["content-type"] == "application/octet-stream" and r.headers["cache-control"] == "no-store"
    # complete files are immutable
    assert alice.put(f"/api/vault/vaults/{vid}/files/{fid}/chunks/0", content=chunks[0], headers=ORIGIN).status_code == 409

    usage = alice.get(f"/api/vault/vaults/{vid}/usage").json()
    assert usage["used_bytes"] == sum(map(len, chunks)) and usage["max_file_bytes"] == 25 * MB

    assert alice.delete(f"/api/vault/vaults/{vid}/files/{fid}", headers=ORIGIN).status_code == 204
    assert alice.get(f"/api/vault/vaults/{vid}/files").json() == []
    assert not (Path(get_settings().storage_dir) / vid / fid).exists()
    assert alice.get(f"/api/vault/vaults/{vid}/usage").json()["used_bytes"] == 0


def test_complete_requires_every_chunk(alice):
    vid, iid = new_vault(alice)
    body = file_body([os.urandom(FULL), last_chunk()])
    alice.post(f"/api/vault/vaults/{vid}/items/{iid}/files", json=body, headers=ORIGIN)
    alice.put(f"/api/vault/vaults/{vid}/files/{body['id']}/chunks/1", content=last_chunk(), headers=ORIGIN)
    assert alice.post(f"/api/vault/vaults/{vid}/files/{body['id']}/complete", headers=ORIGIN).status_code == 409


@pytest.mark.parametrize("index,size", [
    (0, FULL - 1),                      # non-last chunk must be exactly full
    (1, storage.CHUNK_OVERHEAD + 100),  # last chunk must be whole 64 KiB buckets
    (1, FULL + 1),                      # too big
])
def test_chunk_layout_enforced(alice, index, size):
    vid, iid = new_vault(alice)
    body = file_body([os.urandom(FULL), last_chunk()])
    alice.post(f"/api/vault/vaults/{vid}/items/{iid}/files", json=body, headers=ORIGIN)
    r = alice.put(f"/api/vault/vaults/{vid}/files/{body['id']}/chunks/{index}", content=os.urandom(size), headers=ORIGIN)
    assert r.status_code in (413, 422)


def test_chunk_index_out_of_range(alice):
    vid, iid = new_vault(alice)
    body = file_body([last_chunk()])
    alice.post(f"/api/vault/vaults/{vid}/items/{iid}/files", json=body, headers=ORIGIN)
    for idx in (1, -1, 99999):
        assert alice.put(f"/api/vault/vaults/{vid}/files/{body['id']}/chunks/{idx}", content=last_chunk(), headers=ORIGIN).status_code == 404


@pytest.mark.parametrize("chunks,total", [
    (27, 27 * FULL),         # over 25 MB
    (2, 2 * FULL + 1),       # more than the chunks can hold
    (2, FULL),               # less than the chunks need
])
def test_declared_size_checked(alice, chunks, total):
    vid, iid = new_vault(alice)
    body = {"id": str(uuid.uuid4()), "enc_key": env(48), "enc_meta": env(), "chunk_count": chunks, "total_bytes": total}
    assert alice.post(f"/api/vault/vaults/{vid}/items/{iid}/files", json=body, headers=ORIGIN).status_code in (413, 422)


def test_quota(alice, monkeypatch):
    vid, iid = new_vault(alice)
    monkeypatch.setattr(get_settings(), "vault_quota_bytes", 2 * FULL)
    upload(alice, vid, iid, [os.urandom(FULL)])  # counts while uploading, too
    body = file_body([os.urandom(FULL), last_chunk()])
    assert alice.post(f"/api/vault/vaults/{vid}/items/{iid}/files", json=body, headers=ORIGIN).status_code == 409


def test_file_must_belong_to_an_item_in_that_vault(alice):
    vid, _ = new_vault(alice)
    body = file_body([last_chunk()])
    assert alice.post(f"/api/vault/vaults/{vid}/items/{uuid.uuid4()}/files", json=body, headers=ORIGIN).status_code == 404


def test_deleting_item_removes_its_files(alice):
    vid, iid = new_vault(alice)
    fid = upload(alice, vid, iid, [last_chunk()])
    alice.post(f"/api/vault/vaults/{vid}/files/{fid}/complete", headers=ORIGIN)
    assert alice.delete(f"/api/vault/vaults/{vid}/items/{iid}", headers=ORIGIN).status_code == 204
    assert alice.get(f"/api/vault/vaults/{vid}/files").json() == []
    assert not (Path(get_settings().storage_dir) / vid / fid).exists()


def test_other_users_cannot_touch_my_files(client):
    _, a_tok = make_user("alice")
    _, b_tok = make_user("bob")
    as_user(client, a_tok)
    vid, iid = new_vault(client)
    fid = upload(client, vid, iid, [last_chunk()])
    client.post(f"/api/vault/vaults/{vid}/files/{fid}/complete", headers=ORIGIN)

    as_user(client, b_tok)
    bvid, biid = new_vault(client)
    for url in (f"/api/vault/vaults/{vid}/files", f"/api/vault/vaults/{vid}/files/{fid}/chunks/0",
                f"/api/vault/vaults/{vid}/usage", f"/api/vault/vaults/{bvid}/files/{fid}/chunks/0"):
        assert client.get(url).status_code == 404, url
    assert client.delete(f"/api/vault/vaults/{vid}/files/{fid}", headers=ORIGIN).status_code == 404
    assert client.delete(f"/api/vault/vaults/{bvid}/files/{fid}", headers=ORIGIN).status_code == 404
    assert client.post(f"/api/vault/vaults/{vid}/items/{iid}/files", json=file_body([last_chunk()]), headers=ORIGIN).status_code == 404
    # Bob can't attach to Alice's item through his own vault, or reuse her file id
    assert client.post(f"/api/vault/vaults/{bvid}/items/{iid}/files", json=file_body([last_chunk()]), headers=ORIGIN).status_code == 404
    assert client.post(f"/api/vault/vaults/{bvid}/items/{biid}/files", json=file_body([last_chunk()], fid), headers=ORIGIN).status_code == 409

    as_user(client, a_tok)
    assert client.get(f"/api/vault/vaults/{vid}/files/{fid}/chunks/0").status_code == 200


@pytest.mark.parametrize("bad", ["..", "..%2F..%2Fetc", "not-a-uuid", "A" * 36])
def test_path_ids_must_be_uuids(alice, bad):
    vid, _ = new_vault(alice)
    assert alice.get(f"/api/vault/vaults/{vid}/files/{bad}/chunks/0").status_code in (404, 422)
    assert alice.get(f"/api/vault/vaults/{bad}/files").status_code in (404, 422)


def test_storage_refuses_non_canonical_ids():
    with pytest.raises(ValueError):
        storage.chunk_path("../x", str(uuid.uuid4()), 0)
    with pytest.raises(ValueError):
        storage.chunk_path(str(uuid.uuid4()).upper(), str(uuid.uuid4()), 0)
