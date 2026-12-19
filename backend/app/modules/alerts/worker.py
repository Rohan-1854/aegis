"""Background worker: delivers queued alerts, links Telegram chats, announces released emergency
access, and rescans websites weekly.

Runs as a daemon thread inside the API in development. Everything is safe to run from more than
one process (rows are claimed atomically), but in production run one dedicated worker instead.
"""
from __future__ import annotations

import hashlib
import logging
import threading
import time
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import SessionLocal, utcnow
from app.core.security import _aware
from app.modules.alerts import senders, service
from app.modules.alerts.models import AlertChannel, AlertCode, AlertState
from app.modules.audit.service import record

log = logging.getLogger("aegis.alerts.worker")
RESCAN_EVERY = timedelta(days=7)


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
    for upd in telegram_updates(offset):
        try:
            handle_telegram_update(db, upd)
            _set_state(db, "telegram_offset", str(upd["update_id"] + 1))
        except Exception as exc:
            db.rollback()
            log.warning("telegram update failed: %s", type(exc).__name__)
            break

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
    for c in db.scalars(select(AlertCode).where(AlertCode.expires_at < utcnow())):
        db.delete(c)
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
    return stop


if __name__ == "__main__":
    stop = start()
    if stop is None:
        raise SystemExit("The dedicated worker requires AEGIS_ALERTS_WORKER=true")
    stop.wait()
