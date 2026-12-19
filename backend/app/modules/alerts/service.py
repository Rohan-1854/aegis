"""Turning events into alerts, and delivering them.

Events arrive from the audit log (on_audit), from Site Scan, from vault health and from the worker.
Every alert appears in the app. Copies go to each verified channel whose minimum severity it meets,
through an outbox (AlertDelivery) that the worker drains with retries.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Callable

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.modules.alerts import senders
from app.modules.alerts.models import AlertChannel, AlertDelivery, Notification

log = logging.getLogger("aegis.alerts")

LEVEL = {"low": 1, "medium": 2, "high": 3}
MAX_ATTEMPTS = 6
MAX_FAILS = 10  # consecutive failed deliveries before a channel is switched off


@dataclass
class Rule:
    severity: str
    title: str
    body: str
    link: str = "/dashboard"
    recipient: Callable[[Session, dict, str | None], str | None] | None = None  # default: the event's user
    dedupe_minutes: int = 10


def _grant_owner(db: Session, d: dict, _uid: str | None) -> str | None:
    if d.get("owner"):
        return d["owner"]
    from app.modules.vault.models import EmergencyGrant
    g = db.get(EmergencyGrant, d.get("grant", ""))
    return g.owner_id if g else None


def _vault_owner(db: Session, d: dict, _uid: str | None) -> str | None:
    if d.get("owner"):
        return d["owner"]
    from app.modules.vault.models import Vault
    v = db.get(Vault, d.get("vault", ""))
    return v.owner_id if v else None


def _removed_member(_db: Session, d: dict, _uid: str | None) -> str | None:
    return d.get("member")


RULES: dict[str, Rule] = {
    "vault.emergency_requested": Rule(
        "high", "Emergency access to your Vault was requested",
        "One of your emergency contacts asked to open your Vault. If you do nothing, they get read-only access "
        "when the waiting time ends. If this isn't expected, open Aegis and press Deny.", "/dashboard"),
    "vault.emergency_opened": Rule(
        "high", "Your Vault was opened with emergency access",
        "An emergency contact is viewing your Vault (read-only). If that's not OK, open Aegis and press Deny.",
        "/dashboard", dedupe_minutes=60),
    "vault.emergency_accepted": Rule(
        "medium", "An emergency contact accepted your invite",
        "Open your Vault to finish adding them. Aegis checks the invite before trusting it.", "/vault", _grant_owner),
    "vault.emergency_rejected": Rule(
        "high", "Blocked a suspicious emergency-contact invite",
        "An emergency-contact invite failed its security check and was cancelled. If you didn't expect this, "
        "create a new invite and send it in person or by a different app.", "/vault"),
    "vault.invite_accepted": Rule(
        "medium", "Someone accepted your family vault invite",
        "Open your Vault to let them in. Aegis checks the invite before sharing anything.", "/vault", _vault_owner),
    "vault.invite_rejected": Rule(
        "high", "Blocked a suspicious family vault invite",
        "A family vault invite failed its security check and was cancelled. Send a new invite in person or by a "
        "different app.", "/vault"),
    "vault.member_left": Rule(
        "medium", "Someone left a family vault",
        "Aegis will change that vault's key the next time you unlock, so they can't read new items.", "/vault", _vault_owner),
    "vault.member_removed": Rule(
        "medium", "You were removed from a family vault",
        "The vault's owner removed you. Items in that vault are no longer available to you.", "/vault", _removed_member),
    "vault.passkey_unlock_enabled": Rule(
        "medium", "A device can now unlock your Vault",
        "Fingerprint/face unlock was turned on for your Vault. If this wasn't you, remove it under Unlock "
        "settings in the Vault and sign out of other devices.", "/vault"),
    "auth.sessions_revoked": Rule("low", "Signed out of other devices", "All your other sessions were ended.", "/dashboard"),
}


# ------------------------------------------------------------------ device detection
def device_of(ua: str | None) -> str:
    ua = ua or ""
    browser = ("Edge" if "Edg/" in ua else "Opera" if "OPR/" in ua else "Chrome" if "Chrome/" in ua
               else "Firefox" if "Firefox/" in ua else "Safari" if "Safari/" in ua else "a browser")
    os_ = ("Windows" if "Windows" in ua else "Android" if "Android" in ua else "iPhone" if "iPhone" in ua
           else "iPad" if "iPad" in ua else "Mac" if "Mac OS" in ua else "Linux" if "Linux" in ua else "an unknown device")
    return f"{browser} on {os_}"


def _new_device_login(db: Session, event) -> None:
    from app.core.db import AuditEvent
    since = utcnow() - timedelta(days=180)
    prior = db.scalars(select(AuditEvent.user_agent).where(
        AuditEvent.user_id == event.user_id, AuditEvent.id != event.id, AuditEvent.created_at >= since,
        AuditEvent.outcome == "success", AuditEvent.action.in_(("auth.login", "auth.register")))).all()
    if not prior:
        return
    dev = device_of(event.user_agent)
    if any(device_of(u) == dev for u in prior):
        return
    notify(db, event.user_id, "auth.new_device", "high", f"New sign-in: {dev}",
           f"Your account was just signed in on {dev}. If this wasn't you, open Aegis and choose "
           "\"Sign out everywhere else\", then remove any passkey you don't recognise.",
           "/dashboard", dedupe_key=f"dev:{dev}")


def on_audit(db: Session, event) -> None:
    """Called by the audit log after each event is stored. Never raises."""
    try:
        if event.outcome == "success" and event.action == "auth.login" and event.user_id:
            _new_device_login(db, event)
            return
        rule = RULES.get(event.action)
        if not rule:
            return
        if db.get_bind().dialect.name == "postgresql" and (
            rule.recipient or event.action in ("vault.emergency_requested", "vault.emergency_opened")
        ):
            # Cross-account recipients are derived from transitions in migration 0006.
            return
        details = event.details or {}
        uid = rule.recipient(db, details, event.user_id) if rule.recipient else event.user_id
        if uid:
            subject = str(details.get("grant") or details.get("vault") or "")
            notify(db, uid, event.action, rule.severity, rule.title, rule.body, rule.link,
                   dedupe_key=None if event.action == "vault.emergency_requested" else subject,
                   dedupe_minutes=rule.dedupe_minutes)
    except Exception:  # alerts must never break the action that triggered them
        db.rollback()
        log.exception("alert rule failed for %s", event.action)


# ------------------------------------------------------------------ notify + deliver
def notify(db: Session, user_id: str, kind: str, severity: str, title: str, body: str, link: str = "/dashboard",
           dedupe_key: str | None = None, dedupe_minutes: int = 10) -> Notification | None:
    """Create an in-app alert and queue copies to the user's channels. Returns None if deduplicated."""
    assert severity in LEVEL and link.startswith("/")
    key = f"{kind}|{dedupe_key}" if dedupe_key is not None else None
    if key:
        recent = db.scalar(select(Notification.id).where(
            Notification.user_id == user_id, Notification.dedupe_key == key,
            Notification.created_at >= utcnow() - timedelta(minutes=dedupe_minutes)).limit(1))
        if recent:
            return None
    n = Notification(user_id=user_id, kind=kind, severity=severity, title=title[:160], body=body, link=link, dedupe_key=key)
    db.add(n)
    db.flush()
    if db.get_bind().dialect.name != "postgresql":
        for ch in db.scalars(select(AlertChannel).where(AlertChannel.user_id == user_id, AlertChannel.verified.is_(True))):
            if LEVEL[severity] >= LEVEL.get(ch.min_severity, 2):
                db.add(AlertDelivery(notification_id=n.id, channel_id=ch.id))
    db.commit()
    return n


# Only reviewed constants may leave the app, including for previously queued rows.
# Audit rules already contain fixed copy and routes. Other notifications can carry
# user or scanner data, so they need separate external copy.
EXTERNAL = {kind: (r.title, r.body, r.link) for kind, r in RULES.items()}
EXTERNAL.update({
    "vault.family_deleted": ("A family vault was deleted",
                             "The owner deleted a shared vault. Its items are no longer available.", "/vault"),
    "test": ("Test alert", "This is a test from Aegis.", "/alerts"),
    "auth.new_device": ("New sign-in", "Review your recent sign-ins and sign out unfamiliar devices.", "/dashboard"),
    "vault.emergency_released": ("Emergency access released", "Review emergency access now.", "/dashboard"),
    "vault.emergency_available": ("Emergency access is ready", "Open Aegis to review access.", "/vault"),
    "vault.breached": ("Password breach alert", "Review the affected password in your Vault.", "/vault"),
    "site.exposed": ("Website exposure detected", "Review the urgent finding in Site Scan.", "/sites"),
    "site.new_problem": ("New website security issue", "Review the finding in Site Scan.", "/sites"),
    "site.grade_drop": ("Website grade dropped", "Review the latest report in Site Scan.", "/sites"),
    "site.unverified": ("Website verification lost", "Verify ownership again in Site Scan.", "/sites"),
})
_GENERIC = ("Security alert", "Open Aegis to review this alert.", "/alerts")


def send(ch: AlertChannel, n: Notification) -> None:
    title, body, link = EXTERNAL.get(n.kind, _GENERIC)
    urgent = n.severity == "high"
    if ch.type == "push":
        tag = n.kind if n.kind in EXTERNAL else "security"
        senders.send_push(ch.target, {"title": title, "body": body, "url": link, "tag": tag}, urgent=urgent)
        return

    text = f"{'⚠️ ' if urgent else ''}{title}\n\n{body}\n\nOpen Aegis: {senders.full_link(link)}"
    if ch.type == "email":
        senders.send_email(ch.target["email"], f"Aegis: {title}", text)
    elif ch.type == "telegram":
        senders.send_telegram(int(ch.target["chat_id"]), text)
    else:
        raise senders.GoneError("unknown channel type")


def process_pending(db: Session, limit: int = 50) -> int:
    """Deliver due outbox rows. Safe to run from several processes: rows are claimed atomically."""
    now = utcnow()
    due = db.scalars(select(AlertDelivery.id).where(AlertDelivery.status == "pending", AlertDelivery.next_at <= now)
                     .order_by(AlertDelivery.next_at).limit(limit)).all()
    done = 0
    for did in due:
        claimed = db.execute(update(AlertDelivery).where(AlertDelivery.id == did, AlertDelivery.status == "pending")
                             .values(status="sending")).rowcount
        db.commit()
        if not claimed:
            continue
        d = db.get(AlertDelivery, did)
        ch, n = db.get(AlertChannel, d.channel_id), db.get(Notification, d.notification_id)
        d.attempts += 1
        try:
            if not ch or not n or not ch.verified:
                raise senders.GoneError("channel removed")
            send(ch, n)
            d.status, d.sent_at, d.error = "sent", utcnow(), None
            ch.fail_count, ch.last_error = 0, None
            done += 1
        except senders.GoneError as e:
            d.status, d.error = "failed", str(e)[:200]
            if ch:
                ch.verified, ch.last_error = False, f"Turned off: {e}"[:200]
        except Exception as e:  # SendError or anything unexpected: retry with backoff
            msg = str(e)[:200] if isinstance(e, senders.SendError) else type(e).__name__
            d.error = msg
            if d.attempts >= MAX_ATTEMPTS:
                d.status = "failed"
            else:
                d.status, d.next_at = "pending", utcnow() + timedelta(seconds=30 * 2 ** d.attempts)
            if ch:
                ch.fail_count += 1
                ch.last_error = msg
                if ch.fail_count >= MAX_FAILS:
                    ch.verified, ch.last_error = False, f"Turned off after repeated failures: {msg}"[:200]
        db.commit()
    return done


def unstick(db: Session, older_than: timedelta = timedelta(minutes=10)) -> None:
    """Rows left in 'sending' by a crashed worker go back to pending."""
    db.execute(update(AlertDelivery).where(AlertDelivery.status == "sending",
                                           AlertDelivery.next_at < utcnow() - older_than).values(status="pending"))
    db.commit()


def valid_email(addr: str) -> bool:
    return bool(re.fullmatch(r"[^@\s<>\"',;]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}", addr)) and ".." not in addr



