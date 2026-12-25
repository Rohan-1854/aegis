"""Alerts API: the in-app alert list and the user's delivery channels."""
import hmac
import secrets
from datetime import timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import User, get_db, utcnow
from app.core.security import _aware, current_user, rate_limit
from app.modules.alerts import senders
from app.modules.alerts.models import (AlertChannel, AlertCode, AlertCodeRequest,
                                       Notification, TelegramBinding)
from app.modules.alerts.service import LEVEL, local_fanout, notify, valid_email
from app.modules.alerts.webpush import unb64u, valid_endpoint
from app.modules.alerts.worker import code_hash, telegram_digest
from app.modules.audit.service import record
from app.modules.vault.schemas import UUID

router = APIRouter(prefix="/api/alerts", tags=["alerts"])

MAX_CHANNELS = 10
CODE_TTL = timedelta(minutes=15)
MAX_CODE_ATTEMPTS = 5


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReadBody(Strict):
    ids: list[UUID] | None = Field(default=None, max_length=200)  # None = all


class NewEmail(Strict):
    email: str = Field(max_length=254)


class VerifyCode(Strict):
    code: str = Field(pattern=r"^\d{10}$")


class TelegramConfirm(Strict):
    code: str = Field(pattern=r"^[0-9]{8}$", strict=True)


class PushKeys(Strict):
    p256dh: str = Field(pattern=r"^[A-Za-z0-9_-]{80,100}$")
    auth: str = Field(pattern=r"^[A-Za-z0-9_-]{16,32}$")

    @model_validator(mode="after")
    def _usable(self):
        # Keys of the wrong size would be accepted here and then fail every delivery.
        public = unb64u(self.p256dh)
        if len(public) != 65 or public[0] != 4 or len(unb64u(self.auth)) != 16:
            raise ValueError("This browser sent unusable alert keys")
        return self


class NewPush(Strict):
    endpoint: str = Field(max_length=1024)
    keys: PushKeys
    label: str = Field(default="This browser", max_length=80)


class ChannelUpdate(Strict):
    min_severity: str = Field(pattern=r"^(high|medium|low)$")


def _out(c: AlertChannel) -> dict:
    shown = {"email": lambda t: t.get("email"), "telegram": lambda t: None, "push": lambda t: None}[c.type](c.target)
    return {"id": c.id, "type": c.type, "label": c.label, "address": shown, "verified": c.verified,
            "min_severity": c.min_severity, "created_at": c.created_at.isoformat(),
            "last_error": ("Delivery failing" if c.verified else "Delivery disabled") if c.last_error else None,
            "endpoint": c.target.get("endpoint") if c.type == "push" else None}


def _channel(db: Session, cid: str, user: User) -> AlertChannel:
    c = db.get(AlertChannel, cid)
    if not c or c.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    return c


def _room(db: Session, user: User) -> None:
    if db.scalar(select(func.count()).select_from(AlertChannel).where(AlertChannel.user_id == user.id)) >= MAX_CHANNELS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"You can have up to {MAX_CHANNELS} alert destinations")


# ------------------------------------------------------------------ alerts
@router.get("")
def list_alerts(limit: int = 50, user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Notification).where(Notification.user_id == user.id)
                      .order_by(Notification.created_at.desc()).limit(max(1, min(limit, 200))))
    return [{"id": n.id, "kind": n.kind, "severity": n.severity, "title": n.title, "body": n.body, "link": n.link,
             "at": n.created_at.isoformat(), "read": n.read_at is not None,
             "external_suppressed": n.external_suppressed} for n in rows]


@router.get("/unread")
def unread(user: User = Depends(current_user), db: Session = Depends(get_db)):
    q = select(Notification.severity, func.count()).where(Notification.user_id == user.id, Notification.read_at.is_(None)) \
        .group_by(Notification.severity)
    counts = dict(db.execute(q).all())
    return {"count": sum(counts.values()), "high": counts.get("high", 0)}


@router.post("/read")
def mark_read(body: ReadBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    q = update(Notification).where(Notification.user_id == user.id, Notification.read_at.is_(None))
    if body.ids is not None:
        q = q.where(Notification.id.in_(body.ids))
    n = db.execute(q.values(read_at=utcnow())).rowcount
    db.commit()
    return {"marked": n}


@router.post("/test", dependencies=[Depends(rate_limit("alerts_test", "rate_limit_auth"))])
def test_alert(user: User = Depends(current_user), db: Session = Depends(get_db)):
    notify(db, user.id, "test", "high", "Test alert", "This is a test from Aegis. If you can read this, alerts reach you here.",
           "/alerts")
    return {"ok": True}


# ------------------------------------------------------------------ channels
@router.get("/config")
def config():
    settings = senders.get_settings()
    return {"email": senders.email_configured(), "telegram": senders.telegram_configured(),
            "telegram_bot": settings.telegram_bot_username or None,
            "push_key": settings.vapid_public_key or None}


@router.get("/channels")
def list_channels(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [_out(c) for c in db.scalars(select(AlertChannel).where(AlertChannel.user_id == user.id).order_by(AlertChannel.created_at))]


MAX_EMAIL_ISSUES_PER_CHANNEL_HOUR = 3
MAX_EMAIL_ISSUES_PER_ADDRESS_HOUR = 3
MAX_EMAIL_ISSUES_PER_USER_DAY = 10


def _quota_keys() -> tuple[bytes, ...]:
    settings = get_settings()
    paths = [settings.email_quota_key_file]
    if settings.email_quota_previous_key_file:
        paths.append(settings.email_quota_previous_key_file)
    keys = tuple(bytes.fromhex(Path(path).read_text(encoding="ascii").strip()) for path in paths)
    if any(len(key) != 32 for key in keys) or len(set(keys)) != len(keys):
        raise ValueError("Email quota keys must be distinct 32-byte values")
    return keys


def validate_quota_keys() -> None:
    try:
        _quota_keys()
    except OSError:
        # Keep unrelated endpoints available. Issuance rechecks both files and returns 503.
        return
    except ValueError:
        raise RuntimeError("Invalid or duplicate email quota keys") from None


def _address_keys(address: str) -> tuple[str, ...]:
    try:
        keys = _quota_keys()
    except (OSError, ValueError):
        raise HTTPException(503, "Email verification is temporarily unavailable.") from None
    return tuple(hmac.digest(key, address.encode(), "sha256").hex() for key in keys)


def _queue_email_code(db: Session, user: User, ch: AlertChannel) -> str:
    now = utcnow()
    address = ch.target["email"].strip().lower()
    digests = _address_keys(address)
    if db.get_bind().dialect.name == "postgresql":
        previous = digests[1] if len(digests) == 2 else None
        request_id = db.scalar(select(func.aegis_request_email_code(ch.id, digests[0], previous)))
    else:
        from app.modules.alerts.models import EmailBudgetPolicy
        policy = db.get(EmailBudgetPolicy, 1)
        ceiling = policy.hourly_limit if policy else 100
        # SQLite is a development-only fallback. Production quotas are enforced in the guarded
        # PostgreSQL function, under transaction-scoped locks.
        global_count = db.scalar(select(func.count()).select_from(AlertCodeRequest).where(
            AlertCodeRequest.created_at > now - timedelta(hours=1)))
        channel_count = db.scalar(select(func.count()).select_from(AlertCodeRequest).where(
            AlertCodeRequest.channel_id == ch.id,
            AlertCodeRequest.created_at > now - timedelta(hours=1)))
        address_count = db.scalar(select(func.count()).select_from(AlertCodeRequest).where(
            AlertCodeRequest.address_key.in_((*digests, address)),
            AlertCodeRequest.created_at > now - timedelta(hours=1)))
        user_count = db.scalar(select(func.count()).select_from(AlertCodeRequest).where(
            AlertCodeRequest.user_id == user.id,
            AlertCodeRequest.created_at > now - timedelta(days=1)))
        if (global_count >= ceiling or channel_count >= MAX_EMAIL_ISSUES_PER_CHANNEL_HOUR
                or address_count >= MAX_EMAIL_ISSUES_PER_ADDRESS_HOUR
                or user_count >= MAX_EMAIL_ISSUES_PER_USER_DAY):
            raise HTTPException(429, "Please wait before requesting another verification code.")
        request = AlertCodeRequest(user_id=user.id, channel_id=ch.id, address_key=digests[0],
                                   status="pending", created_at=now)
        db.add(request)
        db.flush()
        request_id = request.id
    if not request_id:
        raise HTTPException(429, "Please wait before requesting another verification code.")
    return request_id


@router.post("/channels/email", status_code=202, dependencies=[Depends(rate_limit("alerts_code", "rate_limit_auth"))])
def add_email(body: NewEmail, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    email = body.email.strip()
    if not valid_email(email):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "That doesn't look like an email address.")
    if not senders.email_configured():
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Email alerts aren't set up on this server yet.")
    _room(db, user)
    dup = db.scalars(select(AlertChannel).where(AlertChannel.user_id == user.id, AlertChannel.type == "email")).all()
    if any(c.target.get("email", "").lower() == email.lower() for c in dup):
        raise HTTPException(status.HTTP_409_CONFLICT, "You've already added that address.")
    ch = AlertChannel(user_id=user.id, type="email", label=email, target={"email": email}, verified=False)
    db.add(ch)
    try:
        db.flush()
        _queue_email_code(db, user, ch)
        db.commit()
    except Exception:
        db.rollback()
        raise
    record(db, "alerts.channel_added", "success", request, user_id=user.id, details={"type": "email"})
    return {"status": "sending"}


@router.post("/channels/{cid}/resend", status_code=202,
             dependencies=[Depends(rate_limit("alerts_code", "rate_limit_auth"))])
def resend(cid: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ch = _channel(db, cid, user)
    if ch.type != "email" or ch.verified:
        raise HTTPException(status.HTTP_409_CONFLICT, "Nothing to verify")
    _queue_email_code(db, user, ch)
    db.commit()
    return {"status": "sending"}


@router.post("/channels/{cid}/verify", dependencies=[Depends(rate_limit("alerts_verify", "rate_limit_auth"))])
def verify(cid: str, body: VerifyCode, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ch = _channel(db, cid, user)
    if ch.type != "email":
        raise HTTPException(status.HTTP_409_CONFLICT, "Nothing to verify")
    digest = code_hash(f"{ch.id}:{body.code}")
    if db.get_bind().dialect.name == "postgresql":
        result = db.scalar(select(func.aegis_verify_email_code(ch.id, digest)))
        db.commit()
        if result == "missing":
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
        if result in {"expired", "locked"}:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "That code has expired. Send a new one.")
        if result != "verified":
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "That code isn't right. Check the latest email, or send a new code.")
        db.refresh(ch)
    else:
        code = db.scalar(select(AlertCode).where(AlertCode.channel_id == ch.id, AlertCode.purpose == "email"))
        if not code or _aware(code.expires_at) < utcnow() or code.attempts >= MAX_CODE_ATTEMPTS:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "That code has expired. Send a new one.")
        if not secrets.compare_digest(code.code_hash, digest):
            code.attempts += 1
            db.commit()
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "That code isn't right. Check the latest email, or send a new code.")
        db.delete(code)
        ch.verified, ch.fail_count, ch.last_error = True, 0, None
        db.commit()
    record(db, "alerts.channel_verified", "success", request, user_id=user.id, details={"type": "email"})
    return _out(ch)

@router.post("/channels/telegram", dependencies=[Depends(rate_limit("alerts_code", "rate_limit_auth"))])
def telegram_link(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not senders.telegram_configured():
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Telegram alerts aren't set up on this server yet.")
    _room(db, user)
    token = secrets.token_urlsafe(24)  # Telegram allows [A-Za-z0-9_-], up to 64 chars
    telegram_digest(token)  # refuse to issue links if the confirmation key is unavailable
    if db.get_bind().dialect.name == "postgresql":
        db.scalar(select(func.aegis_begin_telegram(code_hash(token))))
    else:
        db.merge(TelegramBinding(user_id=user.id, token_hash=code_hash(token), chat_id=None,
                                 code_hash=None, attempts=0, expires_at=utcnow() + CODE_TTL))
    db.commit()
    return {"link": f"https://t.me/{senders.get_settings().telegram_bot_username}?start={token}",
            "expires_at": (utcnow() + CODE_TTL).isoformat()}


def _confirm_local(db: Session, uid: str, digest: str) -> bool:
    pending = db.get(TelegramBinding, uid)
    if not pending or not pending.code_hash or _aware(pending.expires_at) <= utcnow():
        return False
    if not hmac.compare_digest(pending.code_hash, digest):
        pending.attempts += 1
        if pending.attempts >= 5:
            db.delete(pending)
        return False
    channels = db.scalars(select(AlertChannel).where(AlertChannel.user_id == uid)).all()
    existing = next((c for c in channels if c.type == "telegram"
                     and c.target.get("chat_id") == pending.chat_id), None)
    if existing is None and len(channels) >= MAX_CHANNELS:
        return False
    notice = Notification(user_id=uid, kind="alerts.telegram_added", severity="high",
                          title="A Telegram alert channel was added to your account",
                          body="Review your alert channels in Aegis.", link="/alerts")
    db.add(notice)
    db.flush()
    local_fanout(db, notice)
    if existing:
        existing.verified, existing.fail_count, existing.last_error = True, 0, None
    else:
        db.add(AlertChannel(user_id=uid, type="telegram", label="Telegram",
                            target={"chat_id": pending.chat_id}, verified=True))
    db.delete(pending)
    return True


@router.post("/channels/telegram/confirm",
             dependencies=[Depends(rate_limit("alerts_verify", "rate_limit_auth"))])
def telegram_confirm(body: TelegramConfirm, user: User = Depends(current_user), db: Session = Depends(get_db)):
    digest = telegram_digest(body.code)

    def activate():
        if db.get_bind().dialect.name == "postgresql":
            ok = db.scalar(select(func.aegis_confirm_telegram(digest)))
        else:
            ok = _confirm_local(db, user.id, digest)
        if not ok:
            db.commit()  # preserve the failed attempt
            raise HTTPException(400, "Invalid or expired Telegram confirmation code.")

    record(db, "alerts.telegram_added", "success", user_id=user.id, transition=activate)
    return {"ok": True}


@router.post("/channels/push", status_code=201)
def add_push(body: NewPush, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not valid_endpoint(body.endpoint):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "This browser's push service isn't supported.")
    existing = db.scalars(select(AlertChannel).where(AlertChannel.user_id == user.id, AlertChannel.type == "push")).all()
    same = next((c for c in existing if c.target.get("endpoint") == body.endpoint), None)
    if same:
        same.target, same.verified, same.fail_count, same.last_error = body.model_dump(exclude={"label"}), True, 0, None
        db.commit()
        return _out(same)
    _room(db, user)
    ch = AlertChannel(user_id=user.id, type="push", label=body.label, target=body.model_dump(exclude={"label"}),
                      verified=True, min_severity="medium")
    db.add(ch)
    db.commit()
    record(db, "alerts.channel_added", "success", request, user_id=user.id, details={"type": "push"})
    return _out(ch)


@router.put("/channels/{cid}")
def update_channel(cid: str, body: ChannelUpdate, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ch = _channel(db, cid, user)
    assert body.min_severity in LEVEL
    ch.min_severity = body.min_severity
    db.commit()
    return _out(ch)


@router.delete("/channels/{cid}", status_code=204)
def delete_channel(cid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ch = _channel(db, cid, user)
    kind = ch.type
    db.delete(ch)
    db.commit()
    record(db, "alerts.channel_removed", "success", request, user_id=user.id, details={"type": kind})
    return Response(status_code=204)
