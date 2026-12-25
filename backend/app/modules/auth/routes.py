"""Passkey (WebAuthn / FIDO2) authentication. No passwords are ever stored.

Flow:
  register/options -> browser creates passkey -> register/verify -> session cookie
  login/options    -> browser signs challenge  -> login/verify    -> session cookie

Discoverable credentials (resident keys) are required, so login needs no username:
the authenticator tells us who the user is, and we never reveal whether a
username exists (no account enumeration).
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, generate_user_handle
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.core.config import get_settings
from app.core.db import Challenge, Credential, User, WebSession, get_db, new_id
from app.core.tenant import bind_identity, lookup
from app.core.text import clean_name
from app.core.security import (
    _aware,
    create_session,
    current_session,
    current_user,
    end_session,
    no_write_budget,
    rate_limit,
)
from app.modules.audit.service import record

settings = get_settings()
router = APIRouter(prefix="/api/auth", tags=["auth"])

CHALLENGE_TTL = timedelta(minutes=5)
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


class RegisterStart(BaseModel):
    username: str
    display_name: str = Field(min_length=1, max_length=64)

    @field_validator("username")
    @classmethod
    def _u(cls, v: str) -> str:
        if not USERNAME_RE.fullmatch(v):
            raise ValueError("3-32 characters: letters, numbers, dot, dash or underscore")
        return v.lower()

    @field_validator("display_name")
    @classmethod
    def _d(cls, v: str) -> str:
        return clean_name(v)


class CeremonyFinish(BaseModel):
    challenge_id: str = Field(max_length=64)
    credential: dict


def reported_transports(credential: dict) -> list[str] | None:
    """How the browser says it reaches the passkey ("internal", "usb"...). Stored, so it is bounded."""
    response = credential.get("response")
    found = response.get("transports") if isinstance(response, dict) else None
    if not isinstance(found, list):
        return None
    return [t for t in found if isinstance(t, str) and re.fullmatch(r"[a-z-]{1,20}", t)][:10]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _take_challenge(db: Session, challenge_id: str, purpose: str):
    """Fetch and delete a challenge in one step: each challenge works only once."""
    if db.get_bind().dialect.name == "postgresql":
        projection = func.aegis_take_challenge(challenge_id, purpose).table_valued(
            "id", "challenge", "purpose", "pending_username", "pending_display_name",
            "pending_user_handle", "expires_at")
        ch = db.execute(select(projection)).one_or_none()
    else:
        ch = db.scalar(delete(Challenge).where(Challenge.id == challenge_id).returning(Challenge))
    db.commit()
    if not ch or ch.purpose != purpose or _aware(ch.expires_at) <= _now():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Sign-in request expired. Please try again.")
    return ch


def _purge_expired(db: Session) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(select(func.aegis_purge_challenges()))
    else:
        db.execute(delete(Challenge).where(Challenge.expires_at <= _now()))


def _username_taken(db: Session, username: str) -> bool:
    if db.get_bind().dialect.name == "postgresql":
        return bool(db.scalar(select(func.aegis_username_taken(username))))
    return db.scalar(select(User.id).where(User.username == username)) is not None


def _advance_counter(db: Session, cred: Credential, new_count: int) -> bool:
    stmt = update(Credential).where(Credential.id == cred.id, Credential.user_id == cred.user_id)
    if new_count or cred.sign_count:
        if new_count <= cred.sign_count:
            return False
        stmt = stmt.where(Credential.sign_count == cred.sign_count).values(sign_count=new_count)
    result = db.execute(stmt.values(last_used_at=_now()).execution_options(synchronize_session=False))
    return result.rowcount == 1


# ------------------------------------------------------------------ registration
@router.post("/register/options", dependencies=[Depends(rate_limit("auth", "rate_limit_auth"))])
def register_options(body: RegisterStart, db: Session = Depends(get_db)):
    _purge_expired(db)
    if _username_taken(db, body.username):
        raise HTTPException(status.HTTP_409_CONFLICT, "That username is taken.")
    handle = generate_user_handle()
    opts = generate_registration_options(
        rp_id=settings.rp_id,
        rp_name=settings.rp_name,
        user_name=body.username,
        user_id=handle,
        user_display_name=body.display_name,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    ch = Challenge(
        challenge=opts.challenge,
        purpose="register",
        pending_username=body.username,
        pending_display_name=body.display_name,
        pending_user_handle=handle,
        expires_at=_now() + CHALLENGE_TTL,
    )
    db.add(ch)
    db.commit()
    return {"challenge_id": ch.id, "options": json.loads(options_to_json(opts))}


@router.post("/register/verify", dependencies=[Depends(rate_limit("auth", "rate_limit_auth"))])
def register_verify(body: CeremonyFinish, request: Request, response: Response, db: Session = Depends(get_db)):
    ch = _take_challenge(db, body.challenge_id, "register")
    try:
        verified = verify_registration_response(
            credential=body.credential,
            expected_challenge=ch.challenge,
            expected_rp_id=settings.rp_id,
            expected_origin=settings.allowed_origins,
            require_user_verification=True,
        )
    except Exception:  # the library also raises plain TypeError, KeyError... on malformed input
        record(db, "auth.register", "failure", request, details={"reason": "invalid_response"})
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Passkey could not be verified.") from None

    # Username may have been claimed between options and verify.
    if _username_taken(db, ch.pending_username):
        raise HTTPException(status.HTTP_409_CONFLICT, "That username is taken.")

    user = User(
        id=new_id(),
        username=ch.pending_username,
        display_name=ch.pending_display_name,
        webauthn_user_handle=ch.pending_user_handle,
    )
    user.credentials.append(
        Credential(
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            transports=reported_transports(body.credential),
        )
    )
    bind_identity(db, user.id)
    db.add(user)
    db.commit()
    record(db, "auth.register", "success", request, user_id=user.id)
    create_session(db, response, user, request, credential_row=user.credentials[0].id)
    return {"id": user.id, "username": user.username, "display_name": user.display_name}


# ------------------------------------------------------------------ login
@router.post("/login/options", dependencies=[Depends(rate_limit("auth", "rate_limit_auth"))])
def login_options(db: Session = Depends(get_db)):
    _purge_expired(db)
    opts = generate_authentication_options(
        rp_id=settings.rp_id,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    ch = Challenge(challenge=opts.challenge, purpose="login", expires_at=_now() + CHALLENGE_TTL)
    db.add(ch)
    db.commit()
    return {"challenge_id": ch.id, "options": json.loads(options_to_json(opts))}


@router.post("/login/verify", dependencies=[Depends(rate_limit("auth", "rate_limit_auth"))])
def login_verify(body: CeremonyFinish, request: Request, response: Response, db: Session = Depends(get_db)):
    ch = _take_challenge(db, body.challenge_id, "login")
    fail = HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign-in failed.")

    raw_id = body.credential.get("rawId") or body.credential.get("id")
    if not isinstance(raw_id, str):
        raise fail
    try:
        cred_id = base64url_to_bytes(raw_id)
    except Exception:
        raise fail
    if db.get_bind().dialect.name == "postgresql":
        cred = lookup(db, Credential, func.aegis_credential(cred_id),
                      "id", "user_id", "public_key", "sign_count")
    else:
        cred = db.scalar(select(Credential).where(Credential.credential_id == cred_id))
    if not cred:
        record(db, "auth.login", "failure", request, details={"reason": "unknown_credential"})
        raise fail
    try:
        verified = verify_authentication_response(
            credential=body.credential,
            expected_challenge=ch.challenge,
            expected_rp_id=settings.rp_id,
            expected_origin=settings.allowed_origins,
            credential_public_key=cred.public_key,
            credential_current_sign_count=cred.sign_count,
            require_user_verification=True,
        )
    except Exception:  # malformed input too: any doubt about a signature is a refusal
        record(db, "auth.login", "failure", request, user_id=cred.user_id, details={"reason": "bad_signature"})
        raise fail from None

    # The user handle returned by the authenticator must match the credential owner.
    bind_identity(db, cred.user_id)
    user = cred.user
    if not user:
        raise fail
    handle = body.credential.get("response", {}).get("userHandle")
    if handle and handle != bytes_to_base64url(user.webauthn_user_handle):
        record(db, "auth.login", "failure", request, user_id=user.id, details={"reason": "handle_mismatch"})
        raise fail

    if not _advance_counter(db, cred, verified.new_sign_count):
        db.rollback()
        raise fail
    db.commit()
    record(db, "auth.login", "success", request, user_id=user.id)
    create_session(db, response, user, request, credential_row=cred.id)
    return {"id": user.id, "username": user.username, "display_name": user.display_name}


# ------------------------------------------------------------------ session
@router.get("/me")
def me(user: User = Depends(current_user)):
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "passkeys": [
            {"id": c.id, "nickname": c.nickname, "created_at": c.created_at, "last_used_at": c.last_used_at}
            for c in user.credentials
        ],
    }


@router.post("/logout", dependencies=[Depends(no_write_budget("sign out this session"))])
def logout(request: Request, response: Response, sess: WebSession = Depends(current_session), db: Session = Depends(get_db)):
    end_session(db, response, sess)
    record(db, "auth.logout", "success", request, user_id=sess.user_id)
    return {"ok": True}


@router.post("/sessions/revoke-others", dependencies=[Depends(no_write_budget("revoke other sessions"))])
def revoke_others(request: Request, sess: WebSession = Depends(current_session), db: Session = Depends(get_db)):
    others = db.scalars(
        select(WebSession).where(
            WebSession.user_id == sess.user_id, WebSession.id != sess.id, WebSession.revoked.is_(False)
        )
    ).all()
    for s in others:
        s.revoked = True
    db.commit()
    record(db, "auth.sessions_revoked", "success", request, user_id=sess.user_id, details={"count": len(others)})
    return {"revoked": len(others)}
