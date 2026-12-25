"""Add or remove a passkey while signed in.

A session cookie alone is never enough for either change:
  add:    confirm with a passkey already on the account -> register the new one
  remove: confirm with a passkey other than the one being removed

The second rule also means the last passkey can't be removed, and that whoever removes one has just
shown that they still hold another. Removing a passkey ends every other session and stops that
passkey opening the Vault. The Vault's contents and its recovery key are not touched.
"""
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field, field_validator
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from webauthn import (generate_authentication_options, generate_registration_options, options_to_json,
                      verify_registration_response)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from app.core.config import get_settings
from app.core.db import Challenge, Credential, User, WebSession, get_db, utcnow
from app.core.security import current_session, rate_limit
from app.modules.audit.service import record
from app.modules.auth.recovery import _step_up
from app.modules.auth.routes import (CHALLENGE_TTL, CeremonyFinish, _advance_counter, _purge_expired,
                                     _take_challenge)
from app.modules.vault.models import UnlockMethod

router = APIRouter(prefix="/api/auth/passkeys", tags=["auth"])
settings = get_settings()
LIMIT = [Depends(rate_limit("passkeys", "rate_limit_auth"))]
MAX_PASSKEYS = 10


class NewPasskey(CeremonyFinish):
    nickname: str = Field(max_length=64)

    @field_validator("nickname")
    @classmethod
    def _name(cls, v: str) -> str:
        v = " ".join(v.split())
        if not v or not v.isprintable():
            raise ValueError("Give this passkey a name, for example My phone")
        return v


def _failed():
    return HTTPException(400, "Your passkey could not be confirmed. Please try again.")


def _challenge(db: Session, session: WebSession, options, purpose: str, target: str | None = None) -> dict:
    """Store a challenge that only this session can use (and, for removal, only for this passkey)."""
    ch = Challenge(challenge=options.challenge, purpose=purpose, user_id=session.user_id, pending_username=target,
                   pending_user_handle=session.id.encode("ascii"), expires_at=utcnow() + CHALLENGE_TTL)
    db.add(ch)
    db.commit()
    return {"challenge_id": ch.id, "options": json.loads(options_to_json(options))}


def _confirm_options(ids: list[bytes]):
    return generate_authentication_options(
        rp_id=settings.rp_id, user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[PublicKeyCredentialDescriptor(id=i) for i in ids])


def _own_ids(db: Session, user_id: str) -> list[bytes]:
    return list(db.scalars(select(Credential.credential_id).where(Credential.user_id == user_id)))


def _still_active(db: Session, session: WebSession) -> bool:
    return db.scalar(select(WebSession.id).where(
        WebSession.id == session.id, WebSession.revoked.is_(False))) is not None


# ------------------------------------------------------------------ add
@router.post("/add/options", dependencies=LIMIT)
def add_options(session: WebSession = Depends(current_session), db: Session = Depends(get_db)):
    _purge_expired(db)
    ids = _own_ids(db, session.user_id)
    if not ids:
        raise _failed()
    if len(ids) >= MAX_PASSKEYS:
        raise HTTPException(409, f"You can have up to {MAX_PASSKEYS} passkeys. Remove one first.")
    return _challenge(db, session, _confirm_options(ids), "passkey_confirm")


@router.post("/add/confirm", dependencies=LIMIT)
def add_confirm(body: CeremonyFinish, session: WebSession = Depends(current_session), db: Session = Depends(get_db)):
    cred, counter, _ = _step_up(db, session, body.model_dump(), "passkey_confirm", _failed)
    if not _advance_counter(db, cred, counter):
        db.rollback()
        raise _failed()
    user = db.get(User, session.user_id)
    options = generate_registration_options(
        rp_id=settings.rp_id, rp_name=settings.rp_name, user_name=user.username,
        user_display_name=user.display_name, user_id=user.webauthn_user_handle,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=i) for i in _own_ids(db, user.id)],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED))
    return _challenge(db, session, options, "passkey_add")


@router.post("/add/finish", status_code=201, dependencies=LIMIT)
def add_finish(body: NewPasskey, request: Request, session: WebSession = Depends(current_session),
               db: Session = Depends(get_db)):
    ch = _take_challenge(db, body.challenge_id, "passkey_add")
    if ch.pending_user_handle != session.id.encode("ascii"):
        raise _failed()
    try:
        verified = verify_registration_response(
            credential=body.credential, expected_challenge=ch.challenge, expected_rp_id=settings.rp_id,
            expected_origin=settings.allowed_origins, require_user_verification=True)
    except Exception:
        raise _failed() from None
    response = body.credential.get("response")
    transports = response.get("transports") if isinstance(response, dict) else None
    fresh = Credential(user_id=session.user_id, credential_id=verified.credential_id,
                       public_key=verified.credential_public_key, sign_count=verified.sign_count,
                       transports=transports, nickname=body.nickname)

    def add():
        # Runs under the audit log's lock, so two additions can't both take the last place, and a
        # recovery or removal that ended this session first is seen here.
        if not _still_active(db, session) or len(_own_ids(db, session.user_id)) >= MAX_PASSKEYS:
            raise _failed()
        db.add(fresh)
        db.flush()

    try:
        record(db, "auth.passkey_added", "success", request, user_id=session.user_id, transition=add)
    except IntegrityError:
        db.rollback()
        raise _failed() from None
    return {"id": fresh.id, "nickname": fresh.nickname}


# ------------------------------------------------------------------ remove
@router.post("/{passkey_id}/remove/options", dependencies=LIMIT)
def remove_options(passkey_id: str, session: WebSession = Depends(current_session), db: Session = Depends(get_db)):
    _purge_expired(db)
    mine = {i: raw for i, raw in db.execute(
        select(Credential.id, Credential.credential_id).where(Credential.user_id == session.user_id))}
    if passkey_id not in mine:
        raise HTTPException(404, "Not found")
    others = [raw for i, raw in mine.items() if i != passkey_id]
    if not others:
        raise HTTPException(409, "This is your only passkey. Add another one first.")
    return _challenge(db, session, _confirm_options(others), "passkey_remove", passkey_id)


def _retire_local(db: Session, session: WebSession, target: str, kept: str) -> bool:
    """SQLite development equivalent of aegis_retire_passkey (migration 0014)."""
    mine = set(db.scalars(select(Credential.id).where(Credential.user_id == session.user_id)))
    if target == kept or not {target, kept} <= mine or not _still_active(db, session):
        return False
    db.execute(delete(Credential).where(Credential.id == target))
    db.execute(update(WebSession).where(WebSession.user_id == session.user_id, WebSession.id != session.id)
               .values(revoked=True))
    return True


@router.post("/{passkey_id}/remove", dependencies=LIMIT)
def remove(passkey_id: str, body: CeremonyFinish, request: Request,
           session: WebSession = Depends(current_session), db: Session = Depends(get_db)):
    kept, counter, bound_to = _step_up(db, session, body.model_dump(), "passkey_remove", _failed)
    if bound_to != passkey_id or kept.id == passkey_id:
        raise _failed()
    raw = db.scalar(select(Credential.credential_id).where(
        Credential.id == passkey_id, Credential.user_id == session.user_id))
    if raw is None:
        raise _failed()

    def retire():
        if db.get_bind().dialect.name == "postgresql":
            done = db.scalar(select(func.aegis_retire_passkey(passkey_id, kept.id, session.id)))
        else:
            done = _retire_local(db, session, passkey_id, kept.id)
        if not done or not _advance_counter(db, kept, counter):
            raise _failed()
        db.execute(delete(UnlockMethod).where(
            UnlockMethod.user_id == session.user_id, UnlockMethod.type == "prf",
            UnlockMethod.credential_id == bytes_to_base64url(raw)))

    record(db, "auth.passkey_removed", "success", request, user_id=session.user_id, transition=retire)
    return {"ok": True}
