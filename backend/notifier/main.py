"""Fixed-template alert egress. This process has provider secrets but no database credentials."""
from __future__ import annotations

import json
import re
import secrets
import smtplib
import ssl
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from email.message import EmailMessage
from email.utils import make_msgid
from functools import lru_cache
from pathlib import Path
from typing import Literal

from anyio import to_thread
from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, ValidationError, model_validator
from starlette.concurrency import run_in_threadpool

from app.core.config import get_settings
from app.modules.alerts.templates import GENERIC_TEMPLATE, TEMPLATE_IDS, template_for
from app.modules.alerts.webpush import Vapid, encrypt, valid_endpoint
from scanner.netguard import BlockedRequest, safe_request

MAX_REQUEST_BYTES = 16_384
MAX_PROVIDER_BODY = 64_000
WINDOW = 60.0
STARTUP_HOLD = 60.0
CODE_RE = re.compile(r"^[0-9]{10}$")
EMAIL_RE = re.compile(r"(?!.*\.\.)[^@\s<>\"',;]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}")
PUSH_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
START_TOKEN_RE = re.compile(r"^/start(?:@([A-Za-z0-9_]{5,32}))? ([A-Za-z0-9_-]{32})$")
TELEGRAM_HOST = "api.telegram.org"


class Delivery(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    channel: Literal["email", "telegram", "push"]
    template: str = Field(min_length=1, max_length=64)
    email: str | None = Field(default=None, max_length=254)
    chat_id: StrictInt | None = None
    endpoint: str | None = Field(default=None, max_length=1024)
    p256dh: str | None = Field(default=None, min_length=80, max_length=100, pattern=r"^[A-Za-z0-9_-]+$")
    auth: str | None = Field(default=None, min_length=16, max_length=32, pattern=r"^[A-Za-z0-9_-]+$")
    code: str | None = Field(default=None, min_length=8, max_length=10, pattern=r"^[0-9]{8,10}$")
    urgent: StrictBool = False

    @model_validator(mode="after")
    def validate_closed_contract(self):
        system = self.template in {"verification_code", "telegram_confirm", "telegram_expired"}
        if self.template not in TEMPLATE_IDS and not system:
            raise ValueError("unsupported template")
        if self.channel == "email" and (self.email is None or not EMAIL_RE.fullmatch(self.email)):
            raise ValueError("invalid email destination")
        if self.template == "verification_code":
            if self.channel != "email" or not self.code or len(self.code) != 10 or self.email is None:
                raise ValueError("invalid verification delivery")
        elif self.template in {"telegram_confirm", "telegram_expired"}:
            if self.template == "telegram_confirm" and (not self.code or len(self.code) != 8):
                raise ValueError("invalid Telegram confirmation")
            if self.channel != "telegram" or self.chat_id is None or self.chat_id <= 0:
                raise ValueError("invalid Telegram response")
        elif self.channel == "email":
            pass
        elif self.channel == "telegram":
            if self.chat_id is None or self.chat_id <= 0:
                raise ValueError("invalid Telegram destination")
        elif self.endpoint is None or self.p256dh is None or self.auth is None:
            raise ValueError("invalid push destination")

        if self.channel != "email" and self.email is not None:
            raise ValueError("unexpected email destination")
        if self.channel != "telegram" and self.chat_id is not None:
            raise ValueError("unexpected Telegram destination")
        if self.channel != "push" and any(v is not None for v in (self.endpoint, self.p256dh, self.auth)):
            raise ValueError("unexpected push destination")
        if self.template not in {"verification_code", "telegram_confirm"} and self.code is not None:
            raise ValueError("unexpected verification code")
        if self.channel != "push" and self.urgent:
            raise ValueError("unexpected urgency")
        return self


class Poll(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    offset: StrictInt = Field(ge=0)


class EgressGate:
    """Process-local rolling cap with an intentional quiet startup/restart window."""

    def __init__(self, now=time.monotonic):
        self._now = now
        self.started = now()
        self._events: deque[float] = deque()
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            now = self._now()
            if now - self.started < STARTUP_HOLD:
                return False
            while self._events and now - self._events[0] >= WINDOW:
                self._events.popleft()
            if len(self._events) >= 60:
                return False
            self._events.append(now)
            return True


gate = EgressGate()
THREAD_TOKENS = 8  # chat.md #93/#94: keep threads well under the container's pids_limit (64)


@asynccontextmanager
async def _lifespan(app):
    # Sync endpoints run in AnyIO's worker threads (default limit 40,
    # https://anyio.readthedocs.io/en/stable/threads.html), and each safe_request can add a
    # watchdog and a DNS helper thread. A small explicit cap keeps the total bounded by design.
    to_thread.current_default_thread_limiter().total_tokens = THREAD_TOKENS
    yield


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=_lifespan)


def _authorized(candidate: str | None) -> bool:
    expected = get_settings().notifier_token
    return bool(expected and candidate and secrets.compare_digest(candidate.encode(), expected.encode()))


async def _payload(request: Request, model: type[BaseModel]) -> BaseModel:
    length = request.headers.get("content-length")
    if length and (not length.isdigit() or int(length) > MAX_REQUEST_BYTES):
        raise HTTPException(413, "Request too large")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_REQUEST_BYTES:
            raise HTTPException(413, "Request too large")
        raw.extend(chunk)
    try:
        return model.model_validate_json(bytes(raw))
    except (ValidationError, ValueError):
        # Do not reflect Pydantic's input values: the body can contain an email address or code.
        raise HTTPException(400, "Invalid notifier request") from None


def _allow_egress() -> None:
    if not gate.take():
        raise HTTPException(503, "Delivery temporarily unavailable")


def _full_link(path: str) -> str:
    s = get_settings()
    if not path.startswith("/"):
        path = "/alerts"
    return s.app_url.rstrip("/") + path


@lru_cache(maxsize=1)
def _vapid() -> Vapid | None:
    s = get_settings()
    if not s.vapid_private_key.strip():
        # Never generate a key here: one made on tmpfs would change on restart and stop matching
        # the public key the API hands to browsers. Use tools/make_vapid.py (chat.md #94 C).
        return None
    return Vapid.load(s.vapid_private_key, s.vapid_subject, s.storage_dir)


def _send_email(to: str, subject: str, body: str) -> None:
    s = get_settings()
    if not s.smtp_host:
        if s.is_production:
            raise HTTPException(503, "Delivery temporarily unavailable")
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = s.smtp_from, to, subject
        msg["Message-ID"] = make_msgid(domain="aegis.local")
        msg["Auto-Submitted"] = "auto-generated"
        msg.set_content(body + "\n\n-- \nAegis security alerts. Manage them under Alerts in the app.\n")
        out = Path(s.outbox_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{time.time_ns()}.eml").write_bytes(bytes(msg))
        return
    if not s.smtp_starttls:
        raise RuntimeError("SMTP TLS is not configured")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.smtp_from, to, subject
    msg["Message-ID"] = make_msgid(domain="aegis.local")
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(body + "\n\n-- \nAegis security alerts. Manage them under Alerts in the app.\n")
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as smtp:
            smtp.ehlo()
            if not smtp.has_extn("starttls"):
                raise RuntimeError("SMTP server did not offer STARTTLS")
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
    except smtplib.SMTPRecipientsRefused:
        raise HTTPException(410, "Destination is no longer available") from None
    except HTTPException:
        raise
    except (smtplib.SMTPException, OSError, RuntimeError):
        raise HTTPException(503, "Delivery temporarily unavailable") from None


def _telegram_call(method: Literal["sendMessage", "getUpdates"], payload: dict) -> dict:
    s = get_settings()
    token = s.telegram_bot_token
    if not token:
        raise HTTPException(503, "Delivery temporarily unavailable")
    url = f"https://{TELEGRAM_HOST}/bot{token}/{method}"
    try:
        result = safe_request(url, "POST", max_redirects=0, max_body=MAX_PROVIDER_BODY, timeout=8, deadline=8,
                             headers={"Content-Type": "application/json"},
                             body=json.dumps(payload, separators=(",", ":")).encode())
        if result.status < 200 or result.status >= 300:
            raise HTTPException(503, "Delivery temporarily unavailable")
        data = json.loads(result.body or b"{}")
        if not isinstance(data, dict) or not data.get("ok"):
            raise HTTPException(503, "Delivery temporarily unavailable")
        return data
    except (BlockedRequest, ValueError, RecursionError):
        raise HTTPException(503, "Delivery temporarily unavailable") from None


def _format_alert(template: str) -> tuple[str, str, str]:
    return template_for(template)


def _deliver(payload: Delivery) -> None:
    if payload.template == "verification_code":
        _send_email(payload.email or "", "Your Aegis verification code",
                    f"Your code is {payload.code}\n\nEnter it in Aegis to start getting security alerts at this address. "
                    "It expires in 15 minutes. If you didn't ask for this, ignore this email.")
        return

    if payload.template in {"telegram_confirm", "telegram_expired"}:
        text = (f"Enter {payload.code} in Aegis Alerts within 10 minutes. Never share this code."
                if payload.template == "telegram_confirm" else
                "This link has expired or was already used. Create a new one in Aegis under Alerts.")
        _telegram_call("sendMessage", {"chat_id": payload.chat_id, "text": text,
                                        "disable_web_page_preview": True})
        return

    title, body, link = _format_alert(payload.template)
    app_link = _full_link(link)
    if payload.channel == "email":
        text = f"{'⚠️ ' if payload.urgent else ''}{title}\n\n{body}\n\nOpen Aegis: {app_link}"
        _send_email(payload.email or "", f"Aegis: {title}", text)
    elif payload.channel == "telegram":
        text = f"{'⚠️ ' if payload.urgent else ''}{title}\n\n{body}\n\nOpen Aegis: {app_link}"
        _telegram_call("sendMessage", {"chat_id": payload.chat_id, "text": text,
                                        "disable_web_page_preview": True})
    else:
        endpoint = payload.endpoint or ""
        if not valid_endpoint(endpoint):
            raise HTTPException(410, "Destination is no longer available")
        vapid = _vapid()
        if vapid is None:
            raise HTTPException(503, "Delivery temporarily unavailable")
        try:
            encrypted = encrypt(json.dumps({"title": title, "body": body, "url": link,
                                            "tag": payload.template if payload.template in TEMPLATE_IDS else "security"},
                                           separators=(",", ":")).encode(), payload.p256dh or "", payload.auth or "")
            headers = {"Authorization": vapid.authorization(endpoint), "Content-Encoding": "aes128gcm",
                       "Content-Type": "application/octet-stream", "TTL": "86400",
                       "Urgency": "high" if payload.urgent else "normal"}
            response = safe_request(endpoint, "POST", max_redirects=0, max_body=4096, timeout=8, deadline=8,
                                    headers=headers, body=encrypted)
        except (ValueError, BlockedRequest):
            raise HTTPException(503, "Delivery temporarily unavailable") from None
        if response.status in (404, 410):
            raise HTTPException(410, "Destination is no longer available")
        if response.status < 200 or response.status >= 300:
            raise HTTPException(503, "Delivery temporarily unavailable")


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/v1/deliver")
async def deliver(request: Request, x_notifier_token: str | None = Header(default=None)):
    if not _authorized(x_notifier_token):
        raise HTTPException(401, "Unauthorized")
    payload = await _payload(request, Delivery)
    await run_in_threadpool(_deliver_after_gate, payload)
    return {"status": "accepted"}


def _deliver_after_gate(payload: Delivery) -> None:
    _allow_egress()
    _deliver(payload)


def _poll_telegram(offset: int) -> dict:
    _allow_egress()
    return _telegram_call("getUpdates", {"offset": offset, "timeout": 0, "limit": 50,
                                          "allowed_updates": ["message"]})


@app.post("/v1/telegram/updates")
async def telegram_updates(request: Request, x_notifier_token: str | None = Header(default=None)):
    if not _authorized(x_notifier_token):
        raise HTTPException(401, "Unauthorized")
    payload = await _payload(request, Poll)
    data = await run_in_threadpool(_poll_telegram, payload.offset)
    s = get_settings()
    bot = (s.telegram_bot_username or "").lstrip("@").lower()
    bounded = []
    next_offset = payload.offset
    updates = data.get("result")
    if not isinstance(updates, list):
        return {"updates": [], "next_offset": next_offset}
    for update in updates[:50]:
        if not isinstance(update, dict):
            continue
        update_id = update.get("update_id")
        if (isinstance(update_id, bool) or not isinstance(update_id, int) or update_id < payload.offset):
            continue
        next_offset = max(next_offset, update_id + 1)
        message = update.get("message")
        chat = message.get("chat") if isinstance(message, dict) else None
        text = message.get("text") if isinstance(message, dict) else None
        chat_id = chat.get("id") if isinstance(chat, dict) else None
        if (isinstance(chat_id, bool) or not isinstance(chat_id, int) or chat_id <= 0
                or not isinstance(chat, dict) or chat.get("type") != "private"
                or not isinstance(text, str) or len(text) > 128):
            continue
        match = START_TOKEN_RE.fullmatch(text.strip())
        if not match:
            continue
        addressed_bot, token = match.groups()
        if addressed_bot and (not bot or addressed_bot.lower() != bot):
            continue
        bounded.append({"update_id": update_id, "chat_id": chat_id, "text": f"/start {token}"})
    return {"updates": bounded, "next_offset": next_offset}
