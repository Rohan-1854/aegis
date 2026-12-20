"""Family vaults: create, invite, confirm, rotate keys, leave, delete.

The server only relays encrypted keys and enforces who may do what. Trust decisions
(is this really the invitee's key? is this the right member list?) are made in the
owner's browser: invite MACs, pinned member keys and key epochs. See VAULT.md §5.
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import JSON, delete, func, literal, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.db import User, get_db, utcnow
from app.core.security import _aware, current_user, no_write_budget, rate_limit
from app.core.tenant import peer_profile
from app.modules.audit.service import record
from app.modules.vault import storage
from app.modules.vault.models import UserKeys, Vault, VaultFile, VaultInvite, VaultItem, VaultMember
from app.modules.vault.routes import _b64u, _begin_write, _membership, _write_member
from app.modules.vault.schemas import UUID, AcceptInvite, ConfirmMember, FamilyVault, NewInvite, Rotation

router = APIRouter(prefix="/api/vault", tags=["vault-family"])

MAX_FAMILY_VAULTS = 5
MAX_MEMBERS = 10
MAX_OPEN_INVITES = 10
INVITE_TTL = timedelta(days=7)


def _owned_family(db: Session, vault_id: str, user: User, *, read: bool = False, recovery: bool = False) -> Vault:
    m = _membership(db, vault_id, user) if read else _write_member(db, vault_id, user, recovery=recovery)
    v = db.get(Vault, vault_id)
    if m.role != "owner":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the vault's owner can do that")
    if v.kind != "family":
        raise HTTPException(status.HTTP_409_CONFLICT, "Your personal vault can't be shared")
    return v


def _check_epoch(v: Vault, epoch: int) -> None:
    if epoch != v.key_epoch:
        raise HTTPException(status.HTTP_409_CONFLICT, "This vault's key was changed. Reload and try again.")


# ------------------------------------------------------------------ create / delete
@router.post("/family", status_code=201)
def create_family(body: FamilyVault, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not db.get(UserKeys, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Set up your vault first")
    owned = db.scalar(select(func.count()).select_from(Vault).where(Vault.owner_id == user.id, Vault.kind == "family"))
    if owned >= MAX_FAMILY_VAULTS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"You can have up to {MAX_FAMILY_VAULTS} family vaults")
    if db.get(Vault, body.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Vault id already used")
    db.add(Vault(id=body.id, owner_id=user.id, kind="family", enc_name=body.enc_name.model_dump(), key_epoch=1))
    db.flush()
    db.add(VaultMember(vault_id=body.id, user_id=user.id, role="owner", wrapped_vk=body.wrapped_vk.model_dump(),
                       enc_pin=body.enc_pin.model_dump()))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Vault id already used")
    record(db, "vault.family_created", "success", request, user_id=user.id, details={"vault": body.id})
    return {"id": body.id}


@router.delete("/vaults/{vault_id}", status_code=204)
def delete_family(vault_id: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    v = _owned_family(db, vault_id, user)
    file_ids = list(db.scalars(select(VaultFile.id).where(VaultFile.vault_id == vault_id)))
    recipients = []
    if db.get_bind().dialect.name != "postgresql":
        recipients = db.scalars(select(VaultMember.user_id).where(
            VaultMember.vault_id == vault_id, VaultMember.user_id != user.id)).all()
    db.delete(v)  # cascades to members, items, files, invites
    db.commit()
    for fid in file_ids:
        storage.delete_file(vault_id, fid)
    record(db, "vault.deleted", "success", request, user_id=user.id, details={"vault": vault_id})
    if recipients:
        from app.modules.alerts.service import EXTERNAL, notify
        for uid in recipients:
            notify(db, uid, "vault.family_deleted", "medium", *EXTERNAL["vault.family_deleted"], dedupe_key=vault_id)
    return Response(status_code=204)


# ------------------------------------------------------------------ members
@router.get("/vaults/{vault_id}/members")
def list_members(vault_id: UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    caller = _membership(db, vault_id, user)
    if db.get_bind().dialect.name == "postgresql":
        roster = func.aegis_roster(vault_id).table_valued(
            "user_id", "display_name", "username", "role", "public_key", "enc_pin", "added_at")
        return [{**dict(row), "public_key": _b64u(row.public_key) if row.public_key else None,
                 "added_at": row.added_at.isoformat()} for row in db.execute(select(roster)).mappings()]
    rows = db.execute(
        select(VaultMember, User, UserKeys).join(User, User.id == VaultMember.user_id)
        .join(UserKeys, UserKeys.user_id == VaultMember.user_id, isouter=True).where(VaultMember.vault_id == vault_id)
    ).all()
    return [{"user_id": m.user_id, "display_name": u.display_name, "username": u.username, "role": m.role,
             "public_key": _b64u(k.public_key) if k else None,
             "enc_pin": m.enc_pin if caller.role == "owner" or user.id == m.user_id else None,
             "added_at": m.added_at.isoformat()}
            for m, u, k in rows]


@router.delete("/vaults/{vault_id}/members/me", status_code=204,
               dependencies=[Depends(no_write_budget("leave family vault"))])
def leave(vault_id: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    m = _write_member(db, vault_id, user, recovery=True)
    if m.role == "owner":
        raise HTTPException(status.HTTP_409_CONFLICT, "The owner can't leave. Delete the vault instead.")
    v = db.get(Vault, vault_id)
    if db.get_bind().dialect.name == "postgresql":
        if not db.scalar(select(func.aegis_leave(vault_id))):
            raise HTTPException(409, "Membership has already changed")
    else:
        db.delete(m)
        v.needs_rotation = True
        db.execute(delete(VaultInvite).where(VaultInvite.vault_id == vault_id))
    db.commit()
    record(db, "vault.member_left", "success", request, user_id=user.id,
           details={"vault": vault_id, "owner": v.owner_id})
    return Response(status_code=204)


@router.delete("/vaults/{vault_id}/members/{user_id}", status_code=204,
               dependencies=[Depends(no_write_budget("revoke family membership"))])
def revoke_member(vault_id: UUID, user_id: UUID, request: Request,
                  user: User = Depends(current_user), db: Session = Depends(get_db)):
    vault = _owned_family(db, vault_id, user, recovery=True)
    target = db.scalar(select(VaultMember).where(
        VaultMember.vault_id == vault_id, VaultMember.user_id == user_id, VaultMember.role != "owner"))
    if not target:
        raise HTTPException(404, "Member not found")
    db.delete(target)
    db.flush()
    vault.needs_rotation = True
    db.execute(delete(VaultInvite).where(VaultInvite.vault_id == vault_id))
    db.commit()
    record(db, "vault.member_removed", "success", request, user_id=user.id,
           details={"vault": vault_id, "member": user_id})
    return Response(status_code=204)


# ------------------------------------------------------------------ invites (owner side)
@router.post("/vaults/{vault_id}/invites", status_code=201, dependencies=[Depends(rate_limit("vault_invite", "rate_limit_auth"))])
def create_invite(vault_id: UUID, body: NewInvite, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    v = _owned_family(db, vault_id, user)
    _check_epoch(v, body.epoch)
    members = db.scalar(select(func.count()).select_from(VaultMember).where(VaultMember.vault_id == vault_id))
    open_invites = db.scalar(select(func.count()).select_from(VaultInvite).where(VaultInvite.vault_id == vault_id))
    if members + open_invites >= MAX_MEMBERS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"A family vault can have up to {MAX_MEMBERS} people")
    if open_invites >= MAX_OPEN_INVITES:
        raise HTTPException(status.HTTP_409_CONFLICT, "Too many open invites. Cancel some first.")
    if db.get(VaultInvite, body.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Invite id already used")
    inv = VaultInvite(id=body.id, vault_id=vault_id, created_by=user.id, enc_secret=body.enc_secret.model_dump(),
                      expires_at=utcnow() + INVITE_TTL)
    db.add(inv)
    db.commit()
    record(db, "vault.invite_created", "success", request, user_id=user.id, details={"vault": vault_id, "invite": body.id})
    return {"id": inv.id, "expires_at": inv.expires_at.isoformat()}


@router.get("/vaults/{vault_id}/invites")
def list_invites(vault_id: UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _owned_family(db, vault_id, user, read=True)
    out = []
    for inv in db.scalars(select(VaultInvite).where(VaultInvite.vault_id == vault_id)):
        u = peer_profile(db, inv.accepted_user_id) if inv.accepted_user_id else None
        k = u.public_key if u else None
        out.append({
            "id": inv.id, "status": inv.status, "enc_secret": inv.enc_secret, "expires_at": inv.expires_at.isoformat(),
            "expired": _aware(inv.expires_at) < utcnow() and inv.status == "pending",
            "mac": inv.mac,
            "invitee": {"user_id": u.id, "display_name": u.display_name, "username": u.username,
                        "public_key": _b64u(k) if k else None} if u else None,
        })
    return out


@router.delete("/vaults/{vault_id}/invites/{invite_id}", status_code=204)
def cancel_invite(vault_id: UUID, invite_id: UUID, request: Request, reason: str = "cancelled",
                  user: User = Depends(current_user), db: Session = Depends(get_db)):
    _owned_family(db, vault_id, user)
    inv = db.get(VaultInvite, invite_id)
    if not inv or inv.vault_id != vault_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Invite not found")
    db.delete(inv)
    db.commit()
    event = "vault.invite_rejected" if reason == "bad_mac" else "vault.invite_cancelled"
    record(db, event, "failure" if reason == "bad_mac" else "success", request, user_id=user.id,
           details={"vault": vault_id, "invite": invite_id})
    return Response(status_code=204)


@router.post("/vaults/{vault_id}/invites/{invite_id}/confirm", status_code=201)
def confirm_invite(vault_id: UUID, invite_id: UUID, body: ConfirmMember, request: Request,
                   user: User = Depends(current_user), db: Session = Depends(get_db)):
    """The owner's browser verified the invitee's MAC and wrapped the VK to their key."""
    v = _owned_family(db, vault_id, user)
    _check_epoch(v, body.epoch)
    inv = db.get(VaultInvite, invite_id)
    if not inv or inv.vault_id != vault_id or inv.status != "accepted" or not inv.accepted_user_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Invite not found")
    if db.scalar(select(VaultMember).where(VaultMember.vault_id == vault_id, VaultMember.user_id == inv.accepted_user_id)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Already a member")
    recipient = inv.accepted_user_id
    envelope, pin = body.wrapped_vk.model_dump(), body.enc_pin.model_dump()
    if db.get_bind().dialect.name == "postgresql":
        consumed = db.scalar(select(func.aegis_confirm_member(
            vault_id, invite_id, recipient, body.epoch, literal(envelope, type_=JSON), literal(pin, type_=JSON))))
    else:
        consumed = db.execute(delete(VaultInvite).where(
            VaultInvite.id == invite_id, VaultInvite.vault_id == vault_id,
            VaultInvite.created_by == user.id, VaultInvite.status == "accepted",
            VaultInvite.accepted_user_id == recipient)).rowcount
        if consumed:
            db.add(VaultMember(vault_id=vault_id, user_id=recipient, role="member",
                               wrapped_vk=envelope, enc_pin=pin))
    if not consumed:
        raise HTTPException(status.HTTP_409_CONFLICT, "Invitation or vault changed. Reload and try again.")
    db.commit()
    record(db, "vault.member_added", "success", request, user_id=user.id,
           details={"vault": vault_id, "member": recipient})
    return {"ok": True}


# ------------------------------------------------------------------ invites (invitee side)
def _invite_preview(db, iid):
    if db.get_bind().dialect.name != "postgresql":
        return db.get(VaultInvite, iid)
    preview = func.aegis_invite(iid).table_valued(
        "id", "vault_id", "created_by", "expires_at", "status", "accepted_user_id", "display_name")
    return db.execute(select(preview)).one_or_none()


@router.get("/invites/{invite_id}", dependencies=[Depends(rate_limit("vault_invite_view", "rate_limit_auth"))])
def view_invite(invite_id: UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    inv = _invite_preview(db, invite_id)
    if not inv:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This invite doesn't exist or was cancelled")
    inviter = inv if db.get_bind().dialect.name == "postgresql" else db.get(User, inv.created_by)
    already = db.scalar(select(VaultMember).where(VaultMember.vault_id == inv.vault_id, VaultMember.user_id == user.id))
    return {
        "id": inv.id, "vault_id": inv.vault_id, "inviter": inviter.display_name if inviter else "Someone",
        "expired": _aware(inv.expires_at) < utcnow(),
        "status": "member" if already else ("accepted_by_you" if inv.accepted_user_id == user.id else inv.status),
    }


@router.post("/invites/{invite_id}/accept", dependencies=[Depends(rate_limit("vault_invite_accept", "rate_limit_auth"))])
def accept_invite(invite_id: UUID, body: AcceptInvite, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    inv = _invite_preview(db, invite_id)
    if inv:
        _begin_write(db, inv.vault_id, invite_id)
        if db.get_bind().dialect.name == "sqlite":
            db.expire(inv)
        inv = _invite_preview(db, invite_id)
    if not inv:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This invite doesn't exist or was cancelled")
    if _aware(inv.expires_at) < utcnow():
        raise HTTPException(status.HTTP_410_GONE, "This invite has expired. Ask for a new one.")
    if inv.status != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, "This invite was already used")
    if inv.created_by == user.id or db.scalar(select(VaultMember).where(VaultMember.vault_id == inv.vault_id, VaultMember.user_id == user.id)):
        raise HTTPException(status.HTTP_409_CONFLICT, "You're already in this vault")
    if not db.get(UserKeys, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Set up your own vault first")
    if db.get_bind().dialect.name == "postgresql":
        if not db.scalar(select(func.aegis_accept_invite(invite_id, body.mac))):
            raise HTTPException(409, "This invite is no longer available")
    else:
        inv.status, inv.accepted_user_id, inv.mac = "accepted", user.id, body.mac
    db.commit()
    record(db, "vault.invite_accepted", "success", request, user_id=user.id,
           details={"vault": inv.vault_id, "invite": inv.id, "owner": inv.created_by})
    return {"ok": True}


# ------------------------------------------------------------------ key rotation
def _lock_rotation(db: Session, vault_id: str) -> Vault:
    # Same lock order as aegis_confirm_member. Refresh any cached epoch.
    vault = db.get(Vault, vault_id, with_for_update=True, populate_existing=True)
    if vault is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Vault changed. Reload and try again.")
    return vault


@router.post("/vaults/{vault_id}/rotate")
def rotate(vault_id: UUID, body: Rotation, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Atomically switch the vault to a new key. Everything must be re-keyed in one go:
    the exact remaining member set, every item (as its next version) and every file."""
    v = _owned_family(db, vault_id, user, recovery=True)
    if body.remove_user_id:
        raise HTTPException(409, "Upgrade Aegis and revoke access before rotating keys.")
    if (body.drop_items or body.drop_files) and not v.needs_rotation:
        raise HTTPException(409, "Recovery requires a frozen vault.")
    if body.epoch != v.key_epoch + 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "This vault's key was changed. Reload and try again.")

    members = {x.user_id: x for x in db.scalars(select(VaultMember).where(VaultMember.vault_id == vault_id))}
    if {x.user_id for x in body.members} != set(members) or len(body.members) != len(members):
        raise HTTPException(409, "The member list changed. Reload and try again.")

    items = {i.id: i for i in db.scalars(select(VaultItem).where(VaultItem.vault_id == vault_id))}
    dropped = {x.id for x in body.drop_items}
    retained = {x.id for x in body.items}
    if (retained | dropped != set(items) or len(body.items) + len(body.drop_items) != len(items)
            or any(x.version != items[x.id].version for x in body.drop_items)
            or any(x.version != items[x.id].version + 1 for x in body.items)):
        raise HTTPException(409, "Items changed while re-keying. Reload and try again.")

    files = {f.id: f for f in db.scalars(select(VaultFile).where(VaultFile.vault_id == vault_id))}
    complete = {fid for fid, f in files.items() if f.status == "complete"}
    kept_files = {x.id for x in body.files}
    dropped_files = {x.id for x in body.drop_files}
    if (kept_files | dropped_files != complete or len(body.files) + len(body.drop_files) != len(complete)
            or any(files[x.id].item_id != x.item_id for x in body.drop_files)
            or any(files[fid].item_id in dropped for fid in kept_files)):
        raise HTTPException(409, "Files changed while re-keying. Reload and try again.")

    now = utcnow()
    for x in body.members:
        members[x.user_id].wrapped_vk, members[x.user_id].enc_pin = x.wrapped_vk.model_dump(), x.enc_pin.model_dump()
    for x in body.items:
        it = items[x.id]
        it.version, it.enc_key, it.data, it.updated_at = x.version, x.enc_key.model_dump(), x.data.model_dump(), now
    for x in body.files:
        files[x.id].enc_key = x.enc_key.model_dump()
    stale_uploads = [f for fid, f in files.items() if fid not in complete or fid in dropped_files]
    for f in stale_uploads:
        db.delete(f)
    db.flush()
    for iid in dropped:
        db.delete(items[iid])
    # Invites carry a secret encrypted with the old key: they must be re-issued.
    for inv in db.scalars(select(VaultInvite).where(VaultInvite.vault_id == vault_id)):
        db.delete(inv)
    if body.enc_name:
        v.enc_name = body.enc_name.model_dump()
    v.key_epoch, v.needs_rotation = body.epoch, False
    db.commit()
    for f in stale_uploads:
        storage.delete_file(vault_id, f.id)
    record(db, "vault.key_rotated", "success", request, user_id=user.id,
           details={"vault": vault_id, "epoch": body.epoch, "dropped_items": len(dropped),
                    "dropped_files": len(dropped_files)})
    return {"epoch": v.key_epoch}
