"""Delivery to external channels. Each sender raises SendError (retry) or GoneError (remove channel).

Only generic text leaves Aegis: titles and short explanations, never vault contents, names of
vault items, or other people's names.
"""
from __future__ import annotations

import json
import smtplib
import ssl
from datetime import datetime
from email.message import EmailMessage
from email.utils import make_msgid
from functools import lru_cache
from pathlib import Path

import httpx

from app.core.config import get_settings
from app.modules.alerts.webpush import Vapid, encrypt, valid_endpoint

_TLS = ssl.create_default_context()


class SendError(Exception):
    pass


class GoneError(Exception):
    """The destination no longer exists (push subscription expired, bot blocked)."""


def full_link(link: str) -> str:
    return get_settings().app_url.rstrip("/") + (link if link.startswith("/") else "/dashboard")


# ------------------------------------------------------------------ email
def email_configured() -> bool:
    s = get_settings()
    if not s.alerts_worker:
        return s.alerts_email_enabled or not s.is_production
    return bool(s.smtp_host) or not s.is_production


def send_email(to: str, subject: str, text: str) -> None:
    s = get_settings()
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.smtp_from, to, subject
    msg["Message-ID"] = make_msgid(domain="aegis.local")
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text + "\n\n-- \nAegis security alerts. Manage them under Alerts in the app.\n")
    if not s.smtp_host:
        if s.is_production:
            raise SendError("email not configured")
        out = Path(s.outbox_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{datetime.now():%Y%m%d-%H%M%S-%f}.eml").write_bytes(bytes(msg))
        return
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15) as smtp:
            if s.smtp_starttls:
                smtp.starttls(context=_TLS)
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
    except smtplib.SMTPRecipientsRefused as e:
        raise GoneError("address refused") from e
    except (smtplib.SMTPException, OSError) as e:
        raise SendError(f"smtp: {type(e).__name__}") from e


# ------------------------------------------------------------------ Telegram
def telegram_configured() -> bool:
    s = get_settings()
    if not s.alerts_worker:
        return s.alerts_telegram_enabled and bool(s.telegram_bot_username)
    return bool(s.telegram_bot_token and s.telegram_bot_username)


def telegram_call(method: str, payload: dict, timeout: float = 15) -> dict:
    s = get_settings()
    try:
        r = httpx.post(f"https://api.telegram.org/bot{s.telegram_bot_token}/{method}", json=payload, timeout=timeout)
    except httpx.HTTPError as e:
        raise SendError(f"telegram: {type(e).__name__}") from e  # never include the URL: it contains the token
    data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    if r.status_code == 403 or (r.status_code == 400 and "chat not found" in str(data.get("description", ""))):
        raise GoneError("bot blocked or chat gone")
    if not data.get("ok"):
        raise SendError(f"telegram: http_{r.status_code}")
    return data


def send_telegram(chat_id: int, text: str) -> None:
    telegram_call("sendMessage", {"chat_id": chat_id, "text": text, "disable_web_page_preview": True})


# ------------------------------------------------------------------ Web Push
@lru_cache
def vapid() -> Vapid | None:
    s = get_settings()
    if s.is_production and not s.vapid_private_key.strip():
        return None
    return Vapid.load(s.vapid_private_key, s.vapid_subject, s.storage_dir)


def send_push(sub: dict, payload: dict, urgent: bool) -> None:
    endpoint = sub.get("endpoint", "")
    if not valid_endpoint(endpoint):
        raise GoneError("endpoint not allowed")
    body = encrypt(json.dumps(payload, separators=(",", ":")).encode(), sub["keys"]["p256dh"], sub["keys"]["auth"])
    key = vapid()
    if key is None:
        raise SendError("push not configured")
    headers = {"Authorization": key.authorization(endpoint), "Content-Encoding": "aes128gcm",
               "Content-Type": "application/octet-stream", "TTL": "86400", "Urgency": "high" if urgent else "normal"}
    try:
        r = httpx.post(endpoint, content=body, headers=headers, timeout=15, follow_redirects=False)
    except httpx.HTTPError as e:
        raise SendError(f"push: {type(e).__name__}") from e
    if r.status_code in (404, 410):
        raise GoneError("subscription expired")
    if r.status_code >= 300:
        raise SendError(f"push: http_{r.status_code}")
