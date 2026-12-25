"""Single-use account recovery. No Vault key material enters this flow."""
import hashlib
import json
import re
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from webauthn import (generate_authentication_options, generate_registration_options, options_to_json,
                      verify_authentication_response, verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import PublicKeyCredentialDescriptor
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationRequirement

from app.core.config import get_settings
from app.core.db import AccountRecovery, Challenge, Credential, User, WebSession, get_db, utcnow
from app.core.security import _enforce, create_session, current_session, rate_limit
from app.core.tenant import bind_identity
from app.modules.alerts.models import Notification
from app.modules.alerts.service import RECOVERY_KIND, local_fanout
from app.modules.alerts.templates import template_for
from app.modules.audit.service import record
from app.modules.auth.routes import CHALLENGE_TTL, _advance_counter, _purge_expired, _take_challenge
from app.modules.vault.models import UnlockMethod

router = APIRouter(prefix="/api/auth/recovery", tags=["auth"])
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
settings = get_settings()


def _new_code() -> tuple[str, str]:
    raw = secrets.token_bytes(16)
    value = int.from_bytes(raw, "big")
    encoded = "".join(ALPHABET[(value >> shift) & 31] for shift in range(125, -1, -5))
    grouped = "-".join([encoded[:5], encoded[5:10], encoded[10:15], encoded[15:20], encoded[20:]])
    return grouped, hashlib.sha256(raw).hexdigest()


def _invalid():
    return HTTPException(400, "Recovery could not be completed. Check your code or try again in ten minutes.")


def _digest(code: str) -> str:
    if not isinstance(code, str) or len(code) > 80 or not code.isascii():
        raise _invalid()
    text = code.upper().replace("-", "").replace(" ", "")
    if len(text) != 26 or text[0] not in "01234567" or any(c not in ALPHABET for c in text):
        raise _invalid()
    value = 0
    for c in text:
        value = value * 32 + ALPHABET.index(c)
    return hashlib.sha256(value.to_bytes(16, "big")).hexdigest()


async def _payload(request: Request):
    # Avoid validation errors reflecting the code or credential in an error response.
    _enforce("recovery", "global", 100)
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 1024 * 1024:
            raise _invalid()
        raw.extend(chunk)
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise _invalid() from None
    if not isinstance(data, dict):
        raise _invalid()
    return data


@router.post("/issue/options", dependencies=[Depends(rate_limit("recovery_issue", "rate_limit_auth"))])
def issue_options(session: WebSession = Depends(current_session), db: Session = Depends(get_db)):
    _purge_expired(db)
    ids = db.scalars(select(Credential.credential_id).where(Credential.user_id == session.user_id)).all()
    if not ids:
        raise _invalid()
    options = generate_authentication_options(
        rp_id=settings.rp_id, user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[PublicKeyCredentialDescriptor(id=value) for value in ids])
    challenge = Challenge(challenge=options.challenge, purpose="recovery_issue", user_id=session.user_id,
                          pending_user_handle=session.id.encode("ascii"), expires_at=utcnow() + CHALLENGE_TTL)
    db.add(challenge)
    db.commit()
    return {"challenge_id": challenge.id, "options": json.loads(options_to_json(options))}


def _step_up(db, session, body, purpose="recovery_issue", invalid=_invalid):
    """Check a fresh passkey confirmation made by this session. Returns the passkey, its new counter
    (the caller stores it) and the target the challenge was bound to, if any."""
    challenge_id, assertion = body.get("challenge_id"), body.get("credential")
    if not isinstance(challenge_id, str) or len(challenge_id) != 36 or not isinstance(assertion, dict):
        raise invalid()
    challenge = _take_challenge(db, challenge_id, purpose)
    if challenge.pending_user_handle != session.id.encode("ascii"):
        raise invalid()
    try:
        raw = base64url_to_bytes(assertion.get("rawId") or assertion["id"])
    except Exception:
        raise invalid() from None
    cred = db.scalar(select(Credential).where(Credential.user_id == session.user_id,
                                               Credential.credential_id == raw))
    if not cred:
        raise invalid()
    try:
        verified = verify_authentication_response(
            credential=assertion, expected_challenge=challenge.challenge,
            expected_rp_id=settings.rp_id, expected_origin=settings.allowed_origins,
            credential_public_key=cred.public_key, credential_current_sign_count=cred.sign_count,
            require_user_verification=True)
    except Exception:
        raise invalid() from None
    handle = assertion.get("response", {}).get("userHandle")
    if handle and handle != bytes_to_base64url(cred.user.webauthn_user_handle):
        raise invalid()
    return cred, verified.new_sign_count, challenge.pending_username


@router.post("/issue", dependencies=[Depends(rate_limit("recovery_issue", "rate_limit_auth"))])
def issue(session: WebSession = Depends(current_session), body: dict = Depends(_payload),
          db: Session = Depends(get_db)):
    cred, counter, _ = _step_up(db, session, body)
    code, digest = _new_code()

    def rotate():
        if db.get_bind().dialect.name == "postgresql":
            db.scalar(select(func.aegis_issue_recovery(digest, session.id)))
        else:
            db.merge(AccountRecovery(user_id=session.user_id, digest=digest,
                                     reserved_ceremony_id=None, reserved_until=None))
            db.flush()
            if not db.scalar(select(WebSession.id).where(WebSession.id == session.id,
                                                         WebSession.revoked.is_(False))):
                raise _invalid()
        if not _advance_counter(db, cred, counter):
            raise _invalid()
        title, message, link = template_for("account.recovery_changed")
        notice = Notification(user_id=session.user_id, kind="account.recovery_changed", severity="high",
                              title=title, body=message, link=link)
        db.add(notice)
        db.flush()
        if db.get_bind().dialect.name != "postgresql":
            local_fanout(db, notice)
        else:
            db.refresh(notice, ["external_suppressed"])
        if notice.external_suppressed:
            db.rollback()
            raise HTTPException(429, "Cannot notify all alert channels yet. Please try again later.")

    try:
        record(db, "auth.recovery_issued", "success", user_id=session.user_id, transition=rotate)
    except IntegrityError:
        db.rollback()
        raise _invalid() from None
    return {"code": code}


@router.post("/options", dependencies=[Depends(rate_limit("recovery", "rate_limit_auth"))])
def options(body: dict = Depends(_payload), db: Session = Depends(get_db)):
    digest = _digest(body.get("code"))
    ceremony = secrets.token_hex(32)
    if db.get_bind().dialect.name == "postgresql":
        uid = db.scalar(select(func.aegis_reserve_recovery(digest, ceremony)))
    else:
        now = utcnow()
        uid = db.scalar(update(AccountRecovery).where(
            AccountRecovery.digest == digest,
            AccountRecovery.reserved_until.is_(None) | (AccountRecovery.reserved_until <= now)
        ).values(reserved_ceremony_id=ceremony, reserved_until=now + timedelta(minutes=10))
                        .returning(AccountRecovery.user_id))
    if not uid:
        raise _invalid()
    bind_identity(db, uid)
    user = db.get(User, uid)
    opts = generate_registration_options(
        rp_id=settings.rp_id, rp_name=settings.rp_name, user_name=user.username,
        user_display_name=user.display_name, user_id=user.webauthn_user_handle,
        challenge=bytes.fromhex(ceremony), timeout=600_000,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
    )
    db.commit()
    return {"challenge_id": ceremony, "options": json.loads(options_to_json(opts))}


def _consume_local(db, digest, ceremony, replacement, fresh):
    uid = db.scalar(update(AccountRecovery).where(
        AccountRecovery.digest == digest, AccountRecovery.reserved_ceremony_id == ceremony,
        AccountRecovery.reserved_until > utcnow()
    ).values(digest=replacement, reserved_ceremony_id=None, reserved_until=None)
                    .returning(AccountRecovery.user_id))
    if not uid or db.scalar(select(Credential.id).where(Credential.credential_id == fresh)):
        raise _invalid()
    db.execute(delete(Credential).where(Credential.user_id == uid))
    db.execute(update(WebSession).where(WebSession.user_id == uid).values(revoked=True))
    title, body, link = template_for(RECOVERY_KIND)
    notice = Notification(user_id=uid, kind=RECOVERY_KIND, severity="high", title=title, body=body, link=link)
    db.add(notice)
    db.flush()
    local_fanout(db, notice)
    return uid


@router.post("/verify", dependencies=[Depends(rate_limit("recovery", "rate_limit_auth"))])
def finish(request: Request, response: Response, body: dict = Depends(_payload), db: Session = Depends(get_db)):
    digest = _digest(body.get("code"))
    ceremony = body.get("challenge_id")
    if (not isinstance(ceremony, str) or not re.fullmatch("[0-9a-f]{64}", ceremony)
            or not isinstance(body.get("credential"), dict)):
        raise _invalid()
    _enforce("recovery", "ceremony:" + ceremony, 5)
    try:
        verified = verify_registration_response(
            credential=body.get("credential"), expected_challenge=bytes.fromhex(ceremony),
            expected_rp_id=settings.rp_id, expected_origin=settings.allowed_origins,
            require_user_verification=True)
    except Exception:
        raise _invalid() from None
    code, replacement = _new_code()
    credential = Credential(credential_id=verified.credential_id, public_key=verified.credential_public_key,
                            sign_count=verified.sign_count)

    def replace():
        if db.get_bind().dialect.name == "postgresql":
            uid = db.scalar(select(func.aegis_consume_recovery(
                digest, ceremony, replacement, verified.credential_id)))
        else:
            uid = _consume_local(db, digest, ceremony, replacement, verified.credential_id)
        if not uid:
            raise _invalid()
        bind_identity(db, uid)
        credential.user_id = uid
        db.add(credential)
        # The retired passkeys must not open the Vault any more. Its recovery key still does.
        db.execute(delete(UnlockMethod).where(UnlockMethod.user_id == uid, UnlockMethod.type == "prf"))
        db.flush()
        return uid

    try:
        record(db, "auth.recovered", "success", transition=replace)
    except IntegrityError:
        db.rollback()
        raise _invalid() from None
    user = db.get(User, credential.user_id)
    create_session(db, response, user, request, credential_row=credential.id)
    return {"code": code}
