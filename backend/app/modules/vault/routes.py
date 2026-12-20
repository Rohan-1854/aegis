"""Zero-knowledge vault API. The server stores and returns encrypted blobs and
enforces who may access which vault; it never decrypts anything."""
import base64
import math
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select, true
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import Credential, User, get_db, utcnow
from app.core.security import current_user, rate_limit
from app.modules.audit.service import record
from app.modules.vault import storage
from app.modules.vault.models import UnlockMethod, UserKeys, Vault, VaultFile, VaultItem, VaultMember
from app.modules.vault.schemas import UUID, ItemUpdate, NewFile, NewItem, PrfMethod, SetupRequest

router = APIRouter(prefix="/api/vault", tags=["vault"])

MAX_ITEMS_PER_VAULT = 5000
MAX_FILES_PER_ITEM = 20
STALE_UPLOAD = timedelta(hours=1)


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _membership(db: Session, vault_id: str, user: User) -> VaultMember:
    m = db.scalar(select(VaultMember).where(VaultMember.vault_id == vault_id, VaultMember.user_id == user.id))
    if not m:
        # 404, not 403: don't reveal whether a vault exists.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vault not found")
    return m


def _begin_write(db: Session, vault_id: str, invite_id: str | None = None) -> None:
    if db.get_bind().dialect.name == "postgresql":
        if not db.scalar(select(func.aegis_lock_vault(vault_id, invite_id))):
            raise HTTPException(404, "Vault or invitation not found")
    else:
        connection = db.connection()
        if not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN IMMEDIATE")


def _write_member(db: Session, vault_id: str, user: User, *, recovery: bool = False) -> VaultMember:
    _begin_write(db, vault_id)
    member = _membership(db, vault_id, user)
    vault = db.get(Vault, vault_id, populate_existing=True)
    if not recovery and vault.needs_rotation:
        raise HTTPException(409, "The owner must open Aegis to finish securing this vault.")
    return member


def _item_out(i: VaultItem) -> dict:
    return {"id": i.id, "version": i.version, "enc_key": i.enc_key, "data": i.data, "updated_at": i.updated_at.isoformat()}


# ------------------------------------------------------------------ keys
@router.get("/keys", dependencies=[Depends(rate_limit("vault_keys", "rate_limit_auth"))])
def get_keys(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    uk = db.get(UserKeys, user.id)
    if not uk:
        return {"set_up": False, "public_key": None, "enc_private_key": None, "unlock_methods": []}
    methods = db.scalars(select(UnlockMethod).where(UnlockMethod.user_id == user.id)).all()
    record(db, "vault.keys_fetched", "success", request, user_id=user.id)
    return {
        "set_up": True,
        "public_key": _b64u(uk.public_key),
        "enc_private_key": uk.enc_private_key,
        "unlock_methods": [
            {"id": m.id, "type": m.type, "credential_id": m.credential_id, "salt": _b64u(m.salt), "kdf": m.kdf,
             "wrapped_uk": m.wrapped_uk, "created_at": m.created_at.isoformat()}
            for m in methods
        ],
    }


@router.post("/unlock-methods/prf", status_code=201)
def add_prf_method(body: PrfMethod, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Let one of the user's own passkeys unlock the vault. Re-enrolling replaces the old wrapping."""
    if not db.get(UserKeys, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Set up the vault first")
    try:
        raw = _unb64u(body.credential_id)
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Invalid credential id")
    cred = db.scalar(select(Credential).where(Credential.credential_id == raw, Credential.user_id == user.id))
    if not cred:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "That passkey isn't registered to your account")
    canonical = _b64u(raw)
    for old in db.scalars(select(UnlockMethod).where(UnlockMethod.user_id == user.id, UnlockMethod.type == "prf",
                                                     UnlockMethod.credential_id == canonical)):
        db.delete(old)
    m = UnlockMethod(user_id=user.id, type="prf", credential_id=canonical, salt=_unb64u(body.salt),
                     wrapped_uk=body.wrapped_uk.model_dump())
    db.add(m)
    db.commit()
    record(db, "vault.passkey_unlock_enabled", "success", request, user_id=user.id, details={"passkey": cred.nickname})
    return {"id": m.id}


@router.delete("/unlock-methods/{method_id}", status_code=204)
def remove_unlock_method(method_id: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    m = db.get(UnlockMethod, method_id)
    if not m or m.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    if m.type == "recovery":
        # The recovery key is the last resort; it can be rotated later, never just removed.
        raise HTTPException(status.HTTP_409_CONFLICT, "The recovery key can't be removed")
    db.delete(m)
    db.commit()
    record(db, "vault.passkey_unlock_removed", "success", request, user_id=user.id)
    return Response(status_code=204)


@router.post("/setup", status_code=201)
def setup(body: SetupRequest, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if db.get(UserKeys, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Vault is already set up")
    if db.get(Vault, body.personal_vault.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Vault id already used")
    db.add(UserKeys(user_id=user.id, public_key=_unb64u(body.public_key),
                    enc_private_key=body.enc_private_key.model_dump()))
    db.add(UnlockMethod(user_id=user.id, type="recovery", salt=_unb64u(body.recovery.salt),
                        wrapped_uk=body.recovery.wrapped_uk.model_dump()))
    db.add(Vault(id=body.personal_vault.id, owner_id=user.id, kind="personal"))
    db.flush()
    db.add(VaultMember(vault_id=body.personal_vault.id, user_id=user.id, role="owner",
                       wrapped_vk=body.personal_vault.wrapped_vk.model_dump()))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Vault is already set up")
    record(db, "vault.setup", "success", request, user_id=user.id)
    return {"ok": True}


# ------------------------------------------------------------------ vaults
@router.get("/vaults")
def list_vaults(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.execute(
        select(Vault, VaultMember).join(VaultMember, VaultMember.vault_id == Vault.id).where(VaultMember.user_id == user.id)
    ).all()
    if not rows:
        return []
    if db.get_bind().dialect.name == "postgresql":
        # Members can see the roster but cannot read other members' wrapped keys.
        roster = func.aegis_roster(Vault.id).table_valued("user_id", "display_name").lateral()
        owner_name = func.max(roster.c.display_name).filter(roster.c.user_id == Vault.owner_id)
        summary = db.execute(
            select(Vault.id, Vault.owner_id, func.count(), owner_name).select_from(Vault)
            .join(roster, true()).where(Vault.id.in_([v.id for v, _ in rows]))
            .group_by(Vault.id, Vault.owner_id)
        ).all()
        member_counts = {vid: count for vid, _, count, _ in summary}
        owners = {uid: name for _, uid, _, name in summary}
    else:
        member_counts = dict(db.execute(
            select(VaultMember.vault_id, func.count()).where(VaultMember.vault_id.in_([v.id for v, _ in rows])).group_by(VaultMember.vault_id)
        ).all())
        owners = {u.id: u.display_name for u in db.scalars(select(User).where(User.id.in_({v.owner_id for v, _ in rows})))}
    counts = dict(db.execute(
        select(VaultItem.vault_id, func.count()).where(VaultItem.vault_id.in_([v.id for v, _ in rows])).group_by(VaultItem.vault_id)
    ).all()) if rows else {}
    frozen = [v.id for v, m in rows if v.needs_rotation and m.role == "owner"]
    pending: dict[str, list[str]] = {}
    if frozen:
        for vid, fid in db.execute(select(VaultFile.vault_id, VaultFile.id).where(
                VaultFile.vault_id.in_(frozen), VaultFile.status == "uploading")):
            pending.setdefault(vid, []).append(fid)
    return [
        {"id": v.id, "kind": v.kind, "role": m.role, "wrapped_vk": m.wrapped_vk, "item_count": counts.get(v.id, 0),
         "unfinished_uploads": pending.get(v.id, []),
         "enc_name": v.enc_name, "key_epoch": v.key_epoch, "needs_rotation": v.needs_rotation,
         "member_count": member_counts.get(v.id, 1), "owner_name": owners.get(v.owner_id)}
        for v, m in rows
    ]


# ------------------------------------------------------------------ items
@router.get("/vaults/{vault_id}/items")
def list_items(vault_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _membership(db, vault_id, user)
    return [_item_out(i) for i in db.scalars(select(VaultItem).where(VaultItem.vault_id == vault_id))]


@router.post("/vaults/{vault_id}/items", status_code=201)
def create_item(vault_id: str, body: NewItem, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    m = _write_member(db, vault_id, user)
    if m.role not in ("owner", "admin", "member"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Read-only access")
    if body.epoch != db.get(Vault, vault_id).key_epoch:
        raise HTTPException(status.HTTP_409_CONFLICT, "This vault's key was changed. Reload and try again.")
    if db.scalar(select(func.count()).select_from(VaultItem).where(VaultItem.vault_id == vault_id)) >= MAX_ITEMS_PER_VAULT:
        raise HTTPException(status.HTTP_409_CONFLICT, "This vault is full")
    item = VaultItem(id=body.id, vault_id=vault_id, version=1, enc_key=body.enc_key.model_dump(), data=body.data.model_dump())
    db.add(item)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Item id already used")
    record(db, "vault.item_created", "success", request, user_id=user.id, details={"vault": vault_id, "item": body.id})
    return _item_out(item)


def _get_item(db: Session, vault_id: str, item_id: str) -> VaultItem:
    item = db.get(VaultItem, item_id)
    if not item or item.vault_id != vault_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Item not found")
    return item


@router.put("/vaults/{vault_id}/items/{item_id}")
def update_item(vault_id: str, item_id: UUID, body: ItemUpdate, request: Request,
                user: User = Depends(current_user), db: Session = Depends(get_db)):
    _write_member(db, vault_id, user)
    item = _get_item(db, vault_id, item_id)
    # Optimistic concurrency: the client must build exactly the next version
    # (that number is also inside the ciphertext's AAD).
    if body.version != item.version + 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "This item was changed on another device. Reload and try again.")
    item.version, item.data, item.updated_at = body.version, body.data.model_dump(), utcnow()
    db.commit()
    record(db, "vault.item_updated", "success", request, user_id=user.id, details={"vault": vault_id, "item": item_id})
    return _item_out(item)


@router.delete("/vaults/{vault_id}/items/{item_id}", status_code=204)
def delete_item(vault_id: str, item_id: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _write_member(db, vault_id, user)
    item = _get_item(db, vault_id, item_id)
    files = db.scalars(select(VaultFile).where(VaultFile.item_id == item.id)).all()
    for f in files:
        db.delete(f)
    db.delete(item)
    db.commit()
    for f in files:
        storage.delete_file(vault_id, f.id)
    record(db, "vault.item_deleted", "success", request, user_id=user.id, details={"vault": vault_id, "item": item_id})
    return Response(status_code=204)


# ------------------------------------------------------------------ files (encrypted attachments)
def _writable(m: VaultMember) -> None:
    if m.role not in ("owner", "admin", "member"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Read-only access")


def _file_out(f: VaultFile) -> dict:
    return {"id": f.id, "item_id": f.item_id, "enc_key": f.enc_key, "enc_meta": f.enc_meta,
            "chunk_count": f.chunk_count, "total_bytes": f.total_bytes, "created_at": f.created_at.isoformat()}


def _get_file(db: Session, vault_id: str, file_id: str) -> VaultFile:
    f = db.get(VaultFile, file_id)
    if not f or f.vault_id != vault_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found")
    return f


def _used_bytes(db: Session, owner_id: str) -> int:
    if db.get_bind().dialect.name == "postgresql":
        # A family member cannot list files in the owner's other vaults.
        return db.scalar(select(func.aegis_usage(owner_id)))
    return db.scalar(
        select(func.coalesce(func.sum(VaultFile.total_bytes), 0))
        .join(Vault, Vault.id == VaultFile.vault_id).where(Vault.owner_id == owner_id)
    ) or 0


def _drop_stale_uploads(db: Session, vault_id: str) -> list[str]:
    cutoff = utcnow() - STALE_UPLOAD
    stale = [f for f in db.scalars(select(VaultFile).where(VaultFile.vault_id == vault_id, VaultFile.status == "uploading"))
             if (f.created_at if f.created_at.tzinfo else f.created_at.replace(tzinfo=cutoff.tzinfo)) < cutoff]
    for f in stale:
        db.delete(f)
    db.flush()
    return [f.id for f in stale]


@router.get("/vaults/{vault_id}/usage")
def usage(vault_id: UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _membership(db, vault_id, user)
    s = get_settings()
    return {"used_bytes": _used_bytes(db, db.get(Vault, vault_id).owner_id),
            "quota_bytes": s.vault_quota_bytes, "max_file_bytes": s.vault_file_max_bytes}


@router.get("/vaults/{vault_id}/files")
def list_files(vault_id: UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _membership(db, vault_id, user)
    return [_file_out(f) for f in db.scalars(
        select(VaultFile).where(VaultFile.vault_id == vault_id, VaultFile.status == "complete"))]


@router.post("/vaults/{vault_id}/items/{item_id}/files", status_code=201,
             dependencies=[Depends(rate_limit("vault_file", "rate_limit_scan"))])
def start_file(vault_id: UUID, item_id: UUID, body: NewFile, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Reserve space for an encrypted file. Chunks are uploaded next, then /complete."""
    _writable(_write_member(db, vault_id, user))
    _get_item(db, vault_id, item_id)
    if body.epoch != db.get(Vault, vault_id).key_epoch:
        raise HTTPException(status.HTTP_409_CONFLICT, "This vault's key was changed. Reload and try again.")
    s = get_settings()
    c, total = body.chunk_count, body.total_bytes
    # The declared layout must be exactly what the client format produces.
    max_padded = s.vault_file_max_bytes + storage.PAD_BUCKET
    if c > math.ceil(max_padded / storage.CHUNK_PLAIN) or total - c * storage.CHUNK_OVERHEAD > max_padded:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"Files can be up to {s.vault_file_max_bytes // (1024 * 1024)} MB")
    if not ((c - 1) * storage.MAX_CHUNK_BYTES + storage.PAD_BUCKET + storage.CHUNK_OVERHEAD <= total <= c * storage.MAX_CHUNK_BYTES):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Size doesn't match the chunk count")
    stale_ids = _drop_stale_uploads(db, vault_id)
    if db.scalar(select(func.count()).select_from(VaultFile).where(VaultFile.item_id == item_id)) >= MAX_FILES_PER_ITEM:
        raise HTTPException(status.HTTP_409_CONFLICT, f"An item can have up to {MAX_FILES_PER_ITEM} files")
    owner_id = db.get(Vault, vault_id).owner_id
    if _used_bytes(db, owner_id) + total > s.vault_quota_bytes:
        raise HTTPException(status.HTTP_409_CONFLICT, "Your vault storage is full. Delete some files to make room.")
    if db.get(VaultFile, body.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "File id already used")
    db.add(VaultFile(id=body.id, vault_id=vault_id, item_id=item_id, enc_key=body.enc_key.model_dump(),
                     enc_meta=body.enc_meta.model_dump(), chunk_count=c, total_bytes=total, status="uploading"))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "File id already used")
    for fid in stale_ids:
        storage.delete_file(vault_id, fid)
    return {"id": body.id}


async def _read_capped(request: Request, cap: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared and (not declared.isdigit() or int(declared) > cap):
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Chunk too large")
    buf = bytearray()
    async for part in request.stream():
        buf += part
        if len(buf) > cap:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Chunk too large")
    return bytes(buf)


@router.put("/vaults/{vault_id}/files/{file_id}/chunks/{index}", status_code=204)
async def put_chunk(vault_id: UUID, file_id: UUID, index: int, request: Request,
                    user: User = Depends(current_user), db: Session = Depends(get_db)):
    _membership(db, vault_id, user)
    data = await _read_capped(request, storage.MAX_CHUNK_BYTES)
    _writable(_write_member(db, vault_id, user))
    f = _get_file(db, vault_id, file_id)
    if f.status != "uploading":
        raise HTTPException(status.HTTP_409_CONFLICT, "This file is already complete")
    if not 0 <= index < f.chunk_count:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such chunk")
    if not storage.valid_chunk_size(len(data), index == f.chunk_count - 1):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Chunk has the wrong size")
    storage.write_chunk(vault_id, file_id, index, data)
    db.commit()
    return Response(status_code=204)


@router.post("/vaults/{vault_id}/files/{file_id}/complete")
def complete_file(vault_id: UUID, file_id: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _writable(_write_member(db, vault_id, user))
    f = _get_file(db, vault_id, file_id)
    if f.status == "complete":
        return _file_out(f)
    sizes = [storage.chunk_size(vault_id, file_id, i) for i in range(f.chunk_count)]
    if None in sizes:
        raise HTTPException(status.HTTP_409_CONFLICT, "Some parts of the file are missing. Please upload it again.")
    if sum(sizes) != f.total_bytes:
        raise HTTPException(status.HTTP_409_CONFLICT, "The uploaded file doesn't match its declared size")
    f.status = "complete"
    db.commit()
    record(db, "vault.file_added", "success", request, user_id=user.id,
           details={"vault": vault_id, "item": f.item_id, "file": f.id, "bytes": f.total_bytes})
    return _file_out(f)


@router.get("/vaults/{vault_id}/files/{file_id}/chunks/{index}")
def get_chunk(vault_id: UUID, file_id: UUID, index: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _membership(db, vault_id, user)
    f = _get_file(db, vault_id, file_id)
    if f.status != "complete" or not 0 <= index < f.chunk_count:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such chunk")
    data = storage.read_chunk(vault_id, file_id, index)
    if data is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such chunk")
    return Response(data, media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store", "Content-Disposition": "attachment"})


@router.delete("/vaults/{vault_id}/files/{file_id}", status_code=204)
def delete_file(vault_id: UUID, file_id: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _writable(_write_member(db, vault_id, user))
    f = _get_file(db, vault_id, file_id)
    db.delete(f)
    db.commit()
    storage.delete_file(vault_id, file_id)
    record(db, "vault.file_deleted", "success", request, user_id=user.id, details={"vault": vault_id, "file": file_id})
    return Response(status_code=204)
