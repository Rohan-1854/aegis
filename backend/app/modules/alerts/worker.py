"""Background worker: delivers queued alerts, links Telegram chats, announces released emergency
access, and rescans websites weekly.

Runs as a daemon thread inside the API in development. Everything is safe to run from more than
one process (rows are claimed atomically), but in production run one dedicated worker instead.
"""
from __future__ import annotations

import hashlib
import logging
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select, true
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import SessionLocal, utcnow
from app.core.security import _aware
from app.modules.alerts import senders, service
from app.modules.alerts.models import AlertChannel, AlertCode, AlertCodeRequest, AlertState
from app.modules.audit.service import record

log = logging.getLogger("aegis.alerts.worker")
RESCAN_EVERY = timedelta(days=7)
MAX_ISSUE_CLAIMS_PER_TICK = 20
MAX_ISSUE_IN_FLIGHT = 20
ISSUE_SEND_CONCURRENCY = 4


def _state(db: Session, key: str, default: str = "") -> str:
    row = db.get(AlertState, key)
    return row.value if row else default


def _set_state(db: Session, key: str, value: str) -> None:
    row = db.get(AlertState, key) or AlertState(key=key, value=value)
    row.value = value
    db.add(row)
    db.commit()


def code_hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


@dataclass
class PendingEmailCode:
    request_id: str
    channel_id: str
    email: str
    code: str
    retry_until: object
    next_attempt: float
    attempts: int = 0


def _reap_email_code_requests(db: Session, force_inflight: bool = False) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.scalar(select(func.aegis_reap_email_codes(force_inflight)))
        db.commit()
        return
    now = utcnow()
    claimed_expired = true() if force_inflight else AlertCodeRequest.claimed_at <= now - timedelta(seconds=30)
    sending_expired = true() if force_inflight else AlertCodeRequest.retry_until <= now
    requests = db.scalars(select(AlertCodeRequest).where(
        (AlertCodeRequest.status == "pending") & (AlertCodeRequest.created_at <= now - timedelta(minutes=15))
        | ((AlertCodeRequest.status == "claimed") & claimed_expired)
        | ((AlertCodeRequest.status == "sending") & sending_expired)))
    for issue in requests:
        for code in db.scalars(select(AlertCode).where(AlertCode.issue_request_id == issue.id)):
            db.delete(code)
        issue.status = "failed"
    for code in db.scalars(select(AlertCode).where(AlertCode.expires_at <= now)):
        db.delete(code)
    for issue in db.scalars(select(AlertCodeRequest).where(AlertCodeRequest.created_at < now - timedelta(hours=24))):
        db.delete(issue)
    db.commit()


def _claim_email_code(db: Session) -> dict | None:
    if db.get_bind().dialect.name == "postgresql":
        claimed = func.aegis_claim_email_code().table_valued(
            "issue_id", "user_id", "channel_id", "email", "retry_until")
        row = db.execute(select(claimed)).first()
        if not row:
            db.commit()
            return None
        issue = dict(row._mapping)
        db.commit()
        return issue
    now = utcnow()
    row = db.scalar(select(AlertCodeRequest).join(AlertChannel, AlertChannel.id == AlertCodeRequest.channel_id)
                    .where(AlertCodeRequest.status == "pending",
                           AlertCodeRequest.created_at > now - timedelta(minutes=15),
                           AlertChannel.type == "email", AlertChannel.verified.is_(False))
                    .order_by(AlertCodeRequest.created_at, AlertCodeRequest.id).limit(1))
    if not row:
        return None
    channel = db.get(AlertChannel, row.channel_id)
    if not channel:
        row.status = "failed"
        db.commit()
        return None
    row.status, row.claimed_at = "claimed", now
    row.retry_until = now + timedelta(minutes=2)
    issue = {"issue_id": row.id, "user_id": row.user_id, "channel_id": row.channel_id,
             "email": channel.target.get("email", ""), "retry_until": row.retry_until}
    db.commit()
    return issue


def _begin_email_code(db: Session, issue: dict, code: str) -> bool:
    digest = code_hash(f"{issue['channel_id']}:{code}")
    if db.get_bind().dialect.name == "postgresql":
        started = bool(db.scalar(select(func.aegis_begin_email_code(issue["issue_id"], digest))))
        db.commit()
        return started
    row = db.get(AlertCodeRequest, issue["issue_id"])
    if not row or row.status != "claimed" or _aware(row.retry_until) <= utcnow():
        db.rollback()
        return False
    for old in db.scalars(select(AlertCode).where(AlertCode.channel_id == row.channel_id,
                                                  AlertCode.purpose == "email")):
        db.delete(old)
    db.add(AlertCode(user_id=row.user_id, channel_id=row.channel_id, purpose="email", code_hash=digest,
                     attempts=0, expires_at=utcnow() + timedelta(minutes=15), issue_request_id=row.id))
    row.status, row.code_expires_at = "sending", utcnow() + timedelta(minutes=15)
    db.commit()
    return True


def _finish_email_code(db: Session, request_id: str) -> bool:
    if db.get_bind().dialect.name == "postgresql":
        result = bool(db.scalar(select(func.aegis_finish_email_code(request_id))))
        db.commit()
        return result
    row = db.get(AlertCodeRequest, request_id)
    if not row or row.status != "sending":
        return False
    row.status = "sent"
    db.commit()
    return True


def _fail_email_code(db: Session, request_id: str, channel_id: str | None = None) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.scalar(select(func.aegis_fail_email_code(request_id)))
    else:
        for code in db.scalars(select(AlertCode).where(AlertCode.issue_request_id == request_id)):
            db.delete(code)
        issue = db.get(AlertCodeRequest, request_id)
        if issue and issue.status in {"pending", "claimed", "sending"}:
            issue.status = "failed"
    if channel_id:
        ch = db.get(AlertChannel, channel_id)
        if ch:
            ch.last_error = "Email provider rejected this address"
    db.commit()


def dispatch_email_issues(db: Session, pending: dict[str, PendingEmailCode], now: float | None = None) -> None:
    """Claim bounded requests and retry one code in memory; no plaintext is persisted."""
    from app.modules.alerts.notifier_client import deliver

    monotonic_now = time.monotonic() if now is None else now
    _reap_email_code_requests(db)
    due: list[PendingEmailCode] = []
    for request_id, issue in list(pending.items()):
        if _aware(issue.retry_until) <= utcnow():
            _fail_email_code(db, request_id, issue.channel_id)
            del pending[request_id]
        elif issue.next_attempt <= monotonic_now:
            due.append(issue)

    claim_count = 0
    while len(pending) < MAX_ISSUE_IN_FLIGHT and claim_count < MAX_ISSUE_CLAIMS_PER_TICK:
        claimed = _claim_email_code(db)
        if claimed is None:
            break
        claim_count += 1
        code = f"{secrets.randbelow(10 ** 10):010d}"
        if not _begin_email_code(db, claimed, code):
            _fail_email_code(db, claimed["issue_id"], claimed["channel_id"])
            continue
        issue = PendingEmailCode(claimed["issue_id"], claimed["channel_id"], claimed["email"], code,
                                 claimed["retry_until"], monotonic_now)
        pending[issue.request_id] = issue
        due.append(issue)

    if not due:
        return
    with ThreadPoolExecutor(max_workers=ISSUE_SEND_CONCURRENCY) as pool:
        futures = {pool.submit(deliver, {"channel": "email", "template": "verification_code",
                                         "email": item.email, "code": item.code}): item for item in due}
        for future in as_completed(futures):
            item = futures[future]
            try:
                future.result()
                _finish_email_code(db, item.request_id)
                pending.pop(item.request_id, None)
            except senders.GoneError:
                _fail_email_code(db, item.request_id, item.channel_id)
                pending.pop(item.request_id, None)
            except Exception as exc:
                item.attempts += 1
                item.next_attempt = monotonic_now + min(30, 5 * (2 ** min(item.attempts - 1, 3)))
                db.rollback()
                log.warning("email issue delivery failed: %s", type(exc).__name__)


# ------------------------------------------------------------------ Telegram linking
def _telegram_template(chat_id: int, template: str) -> None:
    from app.modules.alerts.notifier_client import deliver
    deliver({"channel": "telegram", "template": template, "chat_id": chat_id})


def handle_telegram_update(db: Session, upd: dict) -> None:
    msg = upd.get("message") or {}
    chat = msg.get("chat") or {}
    chat_id = upd.get("chat_id", chat.get("id"))
    text = (upd.get("text") if "text" in upd else msg.get("text") or "").strip()
    if (chat_id is None or isinstance(chat_id, bool) or not isinstance(chat_id, int) or chat_id <= 0
            or (chat and chat.get("type") != "private") or not text.startswith("/start ")):
        return
    token = text.removeprefix("/start ").strip()
    if not token or len(token) > 64 or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in token):
        return
    if db.get_bind().dialect.name == "postgresql":
        linked = bool(db.scalar(select(func.aegis_link_telegram(code_hash(token), chat_id))))
        db.commit()
        _telegram_template(chat_id, "telegram_linked" if linked else "telegram_expired")
        return
    code = db.scalar(select(AlertCode).where(AlertCode.purpose == "telegram",
                                              AlertCode.code_hash == code_hash(token)))
    if not code or _aware(code.expires_at) < utcnow():
        _telegram_template(chat_id, "telegram_expired")
        return
    existing = db.scalar(select(AlertChannel).where(AlertChannel.user_id == code.user_id,
                                                    AlertChannel.type == "telegram",
                                                    AlertChannel.target["chat_id"].as_integer() == chat_id))
    if existing:
        existing.verified, existing.fail_count, existing.last_error = True, 0, None
    else:
        db.add(AlertChannel(user_id=code.user_id, type="telegram", label="Telegram",
                            target={"chat_id": chat_id}, verified=True, min_severity="medium"))
    db.delete(code)
    db.commit()
    _telegram_template(chat_id, "telegram_linked")


def poll_telegram(db: Session) -> None:
    settings = get_settings()
    if not settings.alerts_telegram_enabled or not settings.telegram_bot_username:
        return
    from app.modules.alerts.notifier_client import telegram_updates
    offset = int(_state(db, "telegram_offset", "0"))
    updates, next_offset = telegram_updates(offset)
    failed = False
    for upd in updates:
        try:
            handle_telegram_update(db, upd)
            _set_state(db, "telegram_offset", str(upd["update_id"] + 1))
        except Exception as exc:
            db.rollback()
            log.warning("telegram update failed: %s", type(exc).__name__)
            failed = True
            break
    if not failed and next_offset > int(_state(db, "telegram_offset", "0")):
        # Also acknowledge non-/start updates filtered by the notifier, so a junk message
        # cannot pin the poll cursor ahead of later link commands.
        _set_state(db, "telegram_offset", str(next_offset))

# ------------------------------------------------------------------ time-based events
def announce_released(db: Session) -> None:
    """When an emergency wait ends, tell both the owner and the contact (once per request)."""
    from app.modules.vault.models import EmergencyGrant

    if db.get_bind().dialect.name == "postgresql":
        due = func.aegis_due_grants().table_valued("id", "owner_id", "contact_user_id", "requested_at", "wait_hours")
        grants = db.execute(select(due)).all()
    else:
        grants = db.scalars(select(EmergencyGrant).where(EmergencyGrant.status == "requested")).all()
    for g in grants:
        if not g.requested_at or _aware(g.requested_at) + timedelta(hours=g.wait_hours) > utcnow():
            continue
        key = f"{g.id}:{_aware(g.requested_at).isoformat()}"
        service.notify(db, g.owner_id, "vault.emergency_released", "high", "Emergency access to your Vault is now open",
                       "The waiting time ended without a Deny, so your emergency contact can now read your Vault. "
                       "If that's not OK, open Aegis and press Deny.", "/dashboard", dedupe_key=key, dedupe_minutes=10 ** 6)
        service.notify(db, g.contact_user_id, "vault.emergency_available", "medium", "Emergency access is ready",
                       "The vault you requested access to can now be opened (read-only) from your Vault page.", "/vault",
                       dedupe_key=key, dedupe_minutes=10 ** 6)


def rescan_sites(db: Session) -> None:
    from app.modules.sitescan.models import Site
    from app.modules.sitescan.routes import _latest, perform_scan

    for s in db.scalars(select(Site)).all():
        last = _latest(db, s.id)
        if last and _aware(last.created_at) < utcnow() - RESCAN_EVERY:
            try:
                perform_scan(db, s, scheduled=True)
            except HTTPException as e:
                db.rollback()
                if e.status_code == 429:  # budget spent: deferred to a later run; last report kept as is
                    record(db, "site.scan_deferred", "deferred", user_id=s.user_id, details={"host": s.host})
                else:
                    log.warning("weekly rescan of a site failed: %s", e.status_code)
            except Exception as e:
                db.rollback()
                log.warning("weekly rescan of a site failed: %s", type(e).__name__)


def purge(db: Session) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.scalar(select(func.aegis_reap_email_codes(False)))
        db.commit()
        return
    for c in db.scalars(select(AlertCode).where(AlertCode.expires_at < utcnow())):
        db.delete(c)
    for issue in db.scalars(select(AlertCodeRequest).where(AlertCodeRequest.created_at < utcnow() - timedelta(hours=24))):
        db.delete(issue)
    db.commit()


# ------------------------------------------------------------------ loop
def run_once(db: Session, now: float, last: dict[str, float]) -> None:
    jobs = [("deliver", 5, service.process_pending), ("telegram", 5, poll_telegram), ("released", 60, announce_released),
            ("unstick", 300, service.unstick), ("purge", 3600, purge), ("rescan", 3600, rescan_sites)]
    for name, every, fn in jobs:
        if now - last.get(name, 0) >= every:
            last[name] = now
            try:
                fn(db)
            except Exception as e:
                db.rollback()
                log.warning("alerts job %s failed: %s", name, type(e).__name__)


def _email_issue_loop(stop: threading.Event) -> None:
    pending: dict[str, PendingEmailCode] = {}
    # The agreed worker topology is one active issue dispatcher. On restart, none of the codes
    # retained in the prior process memory can be retried, so revoke every in-flight hash first.
    recovered = False
    while not stop.is_set():
        try:
            with SessionLocal() as db:
                if not recovered:
                    _reap_email_code_requests(db, force_inflight=True)
                    recovered = True
                else:
                    dispatch_email_issues(db, pending)
        except Exception as exc:
            log.warning("email issue dispatcher failed: %s", type(exc).__name__)
        stop.wait(2)


def start() -> threading.Event | None:
    if not get_settings().alerts_worker:
        return None
    stop = threading.Event()

    def loop():
        last: dict[str, float] = {"rescan": time.time()}  # first weekly-rescan check an hour after start
        while not stop.is_set():
            with SessionLocal() as db:
                run_once(db, time.time(), last)
            stop.wait(2)

    threading.Thread(target=loop, name="aegis-alerts", daemon=True).start()
    threading.Thread(target=_email_issue_loop, args=(stop,), name="aegis-email-issues", daemon=True).start()
    return stop


if __name__ == "__main__":
    stop = start()
    if stop is None:
        raise SystemExit("The dedicated worker requires AEGIS_ALERTS_WORKER=true")
    stop.wait()
