"""Emergency access ("break-glass"). See VAULT.md §6.

Only the owner's personal vault can be shared this way (it is never re-keyed, so the
wrapped key stays valid). The server enforces the waiting period; it can't read the
vault, but a compromised server could release early. That limitation is documented.
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import JSON, func, literal, select
from sqlalchemy.orm import Session

from app.core.db import User, get_db, utcnow
from app.core.security import _aware, current_user, no_write_budget, rate_limit
from app.core.tenant import peer_profile
from app.modules.audit.service import record
from app.modules.vault import storage
from app.modules.vault.models import EmergencyGrant, UserKeys, Vault, VaultFile, VaultItem
from app.modules.vault.routes import _b64u, _file_out, _item_out
from app.modules.vault.schemas import UUID, AcceptInvite, EciesEnvelope, KeyEnvelope

router = APIRouter(prefix="/api/vault/emergency", tags=["vault-emergency"])

MAX_CONTACTS = 3
INVITE_TTL = timedelta(days=7)


class NewGrant(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID
    enc_secret: KeyEnvelope
    wait_hours: int = Field(48, ge=24, le=168)


class ConfirmGrant(BaseModel):
    model_config = ConfigDict(extra="forbid")
    wrapped_vk: EciesEnvelope


def release_at(g: EmergencyGrant):
    return _aware(g.requested_at) + timedelta(hours=g.wait_hours) if g.requested_at else None


def _released(g: EmergencyGrant) -> bool:
    return g.status == "requested" and release_at(g) <= utcnow()


def _owned(db: Session, gid: str, user: User) -> EmergencyGrant:
    g = db.get(EmergencyGrant, gid)
    if not g or g.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    return g


def _contacts(db: Session, gid: str | None):
    projection = func.aegis_contact(gid).table_valued(
        "id", "owner_id", "contact_user_id", "status", "wait_hours", "requested_at",
        "expires_at", "vault_id", "wrapped_vk", "display_name")
    return db.execute(select(projection))


def _contact_view(db: Session, gid: str):
    if db.get_bind().dialect.name == "postgresql":
        return _contacts(db, gid).one_or_none()
    return db.get(EmergencyGrant, gid)


def _as_contact(db: Session, gid: str, user: User):
    g = _contact_view(db, gid)
    if not g or g.contact_user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    return g


def _person(db: Session, uid: str | None) -> dict | None:
    if not uid:
        return None
    u = peer_profile(db, uid)
    if not u:
        return None
    k = u.public_key
    return {"user_id": u.id, "display_name": u.display_name, "username": u.username,
            "public_key": _b64u(k) if k else None}


def _state(g: EmergencyGrant) -> str:
    return "released" if _released(g) else g.status


# ------------------------------------------------------------------ owner
@router.post("", status_code=201, dependencies=[Depends(rate_limit("emergency_create", "rate_limit_auth"))])
def create(body: NewGrant, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    vault = db.scalar(select(Vault).where(Vault.owner_id == user.id, Vault.kind == "personal"))
    if not vault:
        raise HTTPException(status.HTTP_409_CONFLICT, "Set up your vault first")
    if db.scalar(select(func.count()).select_from(EmergencyGrant).where(EmergencyGrant.owner_id == user.id)) >= MAX_CONTACTS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"You can have up to {MAX_CONTACTS} emergency contacts")
    if db.get(EmergencyGrant, body.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Id already used")
    g = EmergencyGrant(id=body.id, owner_id=user.id, vault_id=vault.id, enc_secret=body.enc_secret.model_dump(),
                       wait_hours=body.wait_hours, expires_at=utcnow() + INVITE_TTL)
    db.add(g)
    db.commit()
    record(db, "vault.emergency_invited", "success", request, user_id=user.id, details={"grant": g.id, "wait_hours": g.wait_hours})
    return {"id": g.id, "vault_id": vault.id, "expires_at": g.expires_at.isoformat()}


@router.get("/mine")
def mine(user: User = Depends(current_user), db: Session = Depends(get_db)):
    out = []
    for g in db.scalars(select(EmergencyGrant).where(EmergencyGrant.owner_id == user.id)):
        ra = release_at(g)
        out.append({"id": g.id, "vault_id": g.vault_id, "status": _state(g), "wait_hours": g.wait_hours,
                    "enc_secret": g.enc_secret, "mac": g.mac, "contact": _person(db, g.contact_user_id),
                    "invite_expired": g.status == "invited" and _aware(g.expires_at) < utcnow(),
                    "requested_at": g.requested_at.isoformat() if g.requested_at else None,
                    "release_at": ra.isoformat() if ra else None})
    return out


@router.get("/alerts")
def alerts(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Pending requests against my vault: shown on the dashboard so I can deny in time."""
    rows = db.scalars(select(EmergencyGrant).where(EmergencyGrant.owner_id == user.id, EmergencyGrant.status == "requested"))
    return [{"id": g.id, "contact": (_person(db, g.contact_user_id) or {}).get("display_name"),
             "release_at": release_at(g).isoformat(), "released": _released(g)} for g in rows]


@router.post("/{gid}/confirm")
def confirm(gid: UUID, body: ConfirmGrant, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """The owner's browser verified the contact's MAC and wrapped the vault key to their key."""
    g = _owned(db, gid, user)
    if g.status != "accepted":
        raise HTTPException(status.HTTP_409_CONFLICT, "Nothing to confirm")
    envelope = body.wrapped_vk.model_dump()
    if db.get_bind().dialect.name == "postgresql":
        if not db.scalar(select(func.aegis_confirm_contact(gid, literal(envelope, type_=JSON)))):
            raise HTTPException(status.HTTP_409_CONFLICT, "Nothing to confirm")
    else:
        g.wrapped_vk, g.status = envelope, "active"
    db.commit()
    record(db, "vault.emergency_active", "success", request, user_id=user.id, details={"grant": g.id, "contact": g.contact_user_id})
    return {"ok": True}


@router.post("/{gid}/deny", dependencies=[Depends(no_write_budget("deny emergency access"))])
def deny(gid: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _owned(db, gid, user)
    if g.status != "requested":
        raise HTTPException(status.HTTP_409_CONFLICT, "There's no request to deny")
    was_released = _released(g)
    if db.get_bind().dialect.name == "postgresql":
        if not db.scalar(select(func.aegis_deny_contact(gid))):
            raise HTTPException(status.HTTP_409_CONFLICT, "There's no request to deny")
    else:
        g.status, g.requested_at = "active", None
    db.commit()
    record(db, "vault.emergency_denied", "success", request, user_id=user.id,
           details={"grant": g.id, "after_release": was_released})
    return {"ok": True}


@router.delete("/{gid}", status_code=204, dependencies=[Depends(no_write_budget("revoke emergency grant"))])
def revoke(gid: UUID, request: Request, reason: str = "revoked", user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _owned(db, gid, user)
    db.delete(g)
    db.commit()
    bad = reason == "bad_mac"
    record(db, "vault.emergency_rejected" if bad else "vault.emergency_revoked", "failure" if bad else "success",
           request, user_id=user.id, details={"grant": gid})
    return Response(status_code=204)


# ------------------------------------------------------------------ contact
@router.get("/invite/{gid}", dependencies=[Depends(rate_limit("emergency_view", "rate_limit_auth"))])
def view_invite(gid: UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _contact_view(db, gid)
    if not g or (g.status != "invited" and user.id not in (g.owner_id, g.contact_user_id)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This invite doesn't exist or was cancelled")
    owner = g if db.get_bind().dialect.name == "postgresql" else db.get(User, g.owner_id)
    return {"id": g.id, "owner": owner.display_name if owner else "Someone", "wait_hours": g.wait_hours,
            "expired": _aware(g.expires_at) < utcnow(),
            "status": "accepted_by_you" if g.contact_user_id == user.id else g.status}


@router.post("/invite/{gid}/accept", dependencies=[Depends(rate_limit("emergency_accept", "rate_limit_auth"))])
def accept(gid: UUID, body: AcceptInvite, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _contact_view(db, gid)
    if not g:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This invite doesn't exist or was cancelled")
    if g.status != "invited":
        raise HTTPException(status.HTTP_409_CONFLICT, "This invite was already used")
    if _aware(g.expires_at) < utcnow():
        raise HTTPException(status.HTTP_410_GONE, "This invite has expired. Ask for a new one.")
    if g.owner_id == user.id:
        raise HTTPException(status.HTTP_409_CONFLICT, "You can't be your own emergency contact")
    if not db.get(UserKeys, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Set up your own vault first")
    if db.get_bind().dialect.name == "postgresql":
        if not db.scalar(select(func.aegis_accept_contact(gid, body.mac))):
            raise HTTPException(409, "This invitation is no longer available")
    else:
        g.status, g.contact_user_id, g.mac = "accepted", user.id, body.mac
    db.commit()
    record(db, "vault.emergency_accepted", "success", request, user_id=user.id,
           details={"grant": g.id, "owner": g.owner_id})
    return {"ok": True}


@router.get("/trusted")
def trusted(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Grants where I'm the trusted contact. The wrapped key appears only once released."""
    out = []
    postgres = db.get_bind().dialect.name == "postgresql"
    grants = _contacts(db, None) if postgres else db.scalars(
        select(EmergencyGrant).where(EmergencyGrant.contact_user_id == user.id))
    for g in grants:
        ra = release_at(g)
        rel = g.vault_id is not None if postgres else _released(g)
        owner = g if postgres else db.get(User, g.owner_id)
        out.append({"id": g.id, "owner": owner.display_name if owner else "Someone", "owner_id": g.owner_id,
                    "status": "released" if rel else g.status, "wait_hours": g.wait_hours, "vault_id": g.vault_id if rel else None,
                    "requested_at": g.requested_at.isoformat() if g.requested_at else None,
                    "release_at": ra.isoformat() if ra else None, "wrapped_vk": g.wrapped_vk if rel else None})
    return out


@router.post("/{gid}/request", dependencies=[Depends(rate_limit("emergency_request", "rate_limit_auth"))])
def request_access(gid: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _as_contact(db, gid, user)
    if g.status != "active":
        raise HTTPException(status.HTTP_409_CONFLICT, "Access can't be requested right now")
    if db.get_bind().dialect.name == "postgresql":
        requested = db.scalar(select(func.aegis_request_access(gid)))
        if not requested:
            raise HTTPException(409, "Access can't be requested right now")
    else:
        requested = utcnow()
        g.status, g.requested_at = "requested", requested
    db.commit()
    # Shows on the owner's dashboard and audit log. Email/phone alerts arrive with the Alerts module.
    record(db, "vault.emergency_requested", "success", request, user_id=g.owner_id,
           details={"grant": g.id, "contact": user.id, "wait_hours": g.wait_hours})
    return {"release_at": (_aware(requested) + timedelta(hours=g.wait_hours)).isoformat()}


def _released_grant(db: Session, gid: str, user: User):
    g = _as_contact(db, gid, user)
    released = g.vault_id is not None if db.get_bind().dialect.name == "postgresql" else _released(g)
    if not released:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Access hasn't been released")
    return g


@router.get("/{gid}/items")
def items(gid: UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _released_grant(db, gid, user)
    record(db, "vault.emergency_opened", "success", request, user_id=g.owner_id, details={"grant": g.id, "contact": user.id})
    return [_item_out(i) for i in db.scalars(select(VaultItem).where(VaultItem.vault_id == g.vault_id))]


@router.get("/{gid}/files")
def files(gid: UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _released_grant(db, gid, user)
    return [_file_out(f) for f in db.scalars(
        select(VaultFile).where(VaultFile.vault_id == g.vault_id, VaultFile.status == "complete"))]


@router.get("/{gid}/files/{file_id}/chunks/{index}")
def chunk(gid: UUID, file_id: UUID, index: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _released_grant(db, gid, user)
    f = db.get(VaultFile, file_id)
    if not f or f.vault_id != g.vault_id or f.status != "complete" or not 0 <= index < f.chunk_count:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such chunk")
    data = storage.read_chunk(g.vault_id, file_id, index)
    if data is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such chunk")
    return Response(data, media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store", "Content-Disposition": "attachment"})


