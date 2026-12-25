"""Cross-cutting security controls: headers, origin checks (CSRF), rate limiting,
sessions and request metadata."""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from math import ceil

from fastapi import Depends, HTTPException, Request, Response, status
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError, TimeoutError as RedisTimeoutError
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings
from app.core.db import Credential, User, WebSession, get_db
from app.core.limits import RedisLimiter, network_key
from app.core.tenant import bind_identity, lookup

settings = get_settings()

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


# --------------------------------------------------------------------------- headers
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-site"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        # API returns JSON only: lock it down completely.
        h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        h["Cache-Control"] = "no-store"
        if settings.is_production:
            h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        return response


# --------------------------------------------------------------------------- CSRF
class OriginCheckMiddleware(BaseHTTPMiddleware):
    """Reject state-changing requests whose Origin isn't on the allow-list.

    Combined with SameSite=Strict session cookies this blocks CSRF without tokens.
    """

    async def dispatch(self, request: Request, call_next):
        if request.method not in SAFE_METHODS:
            origin = request.headers.get("origin")
            if origin not in settings.allowed_origins:
                return _json_error(status.HTTP_403_FORBIDDEN, "Origin not allowed")
        return await call_next(request)


def _json_error(code: int, msg: str) -> Response:
    from fastapi.responses import JSONResponse

    return JSONResponse({"detail": msg}, status_code=code)


# --------------------------------------------------------------------------- rate limit
class RateLimiter:
    """Single-process sliding window for development without Redis."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def retry_after(self, key: str, limit: int, window: int) -> int:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return max(1, ceil(q[0] + window - now))
            q.append(now)
            return 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = (RateLimiter() if settings.env == "development" and not settings.redis_host
           else RedisLimiter(settings))


def client_ip(request: Request) -> str:
    # Behind a trusted proxy (Cloudflare) configure uvicorn --proxy-headers
    # with --forwarded-allow-ips so request.client reflects the real client.
    return request.client.host if request.client else "unknown"


def _enforce(bucket: str, subject: str, limit: int) -> None:
    try:
        retry = limiter.retry_after(f"{bucket}:{subject}", limit, settings.rate_limit_window_seconds)
    except RedisError as exc:
        # Vault-key reads may remain available during a transport outage, but an OOM,
        # authentication/authorization error, or other Redis failure must not disable
        # the limiter. Use exact exception types: redis-py also subclasses these for
        # auth, ACL, and capacity errors that are not transport outages.
        if bucket == "vault_keys" and type(exc) in (RedisConnectionError, RedisTimeoutError):
            return
        raise HTTPException(503, "Rate limiting temporarily unavailable.") from None
    if retry:
        raise HTTPException(429, "Too many requests, slow down.", headers={"Retry-After": str(retry)})


WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def no_write_budget(reason: str):
    """Mark a containment operation that must remain available during an outage."""
    def exempt(request: Request) -> None:
        request.state.write_exemption = reason

    exempt.write_exemption = reason
    return exempt


def rate_limit(bucket: str, limit_attr: str):
    def dep(request: Request) -> None:
        limit = getattr(settings, limit_attr)
        _enforce(bucket, "ip:" + network_key(client_ip(request)), limit)
        # Charge an account only after validation, never from a cookie value.
        request.state.account_limit = (bucket, limit)

    return dep


# --------------------------------------------------------------------------- sessions
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _aware(dt: datetime) -> datetime:
    # SQLite drops tzinfo; treat stored values as UTC.
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def create_session(db: Session, response: Response, user: User, request: Request,
                   *, credential_row: str) -> None:
    # Hold the credential through session insertion. Recovery deletes credentials
    # before revoking sessions, so a concurrent old login cannot survive it.
    active = db.scalar(select(Credential.id).where(
        Credential.id == credential_row, Credential.user_id == user.id).with_for_update())
    if not active:
        raise HTTPException(401, "Sign-in failed.")
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    db.add(
        WebSession(
            token_hash=_hash_token(token),
            user_id=user.id,
            expires_at=now + timedelta(minutes=settings.session_ttl_minutes),
            ip=client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:256],
        )
    )
    db.commit()
    response.set_cookie(
        settings.cookie_name,
        token,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="strict",
        max_age=settings.session_ttl_minutes * 60,
        path="/",
    )


def _load_session(db: Session, request: Request) -> WebSession | None:
    token = request.cookies.get(settings.cookie_name)
    if not token:
        return None
    digest = _hash_token(token)
    if db.get_bind().dialect.name == "postgresql":
        sess = lookup(db, WebSession, func.aegis_session(digest),
                      "id", "user_id", "revoked", "expires_at", "last_seen_at")
    else:
        sess = db.scalar(select(WebSession).where(WebSession.token_hash == digest))
    if not sess or sess.revoked:
        return None
    now = datetime.now(timezone.utc)
    if _aware(sess.expires_at) < now:
        return None
    if _aware(sess.last_seen_at) < now - timedelta(minutes=settings.session_idle_minutes):
        return None
    if policy := getattr(request.state, "account_limit", None):
        _enforce(policy[0], f"user:{sess.user_id}", policy[1])
    elif request.method in WRITE_METHODS and not getattr(request.state, "write_exemption", None):
        _enforce("write", f"user:{sess.user_id}", settings.rate_limit_write)
    bind_identity(db, sess.user_id)
    sess.last_seen_at = now
    db.commit()
    return sess


def current_session(request: Request, db: Session = Depends(get_db)) -> WebSession:
    sess = _load_session(db, request)
    if not sess:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not signed in")
    return sess


def current_user(sess: WebSession = Depends(current_session), db: Session = Depends(get_db)) -> User:
    user = db.get(User, sess.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not signed in")
    return user


def optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    sess = _load_session(db, request)
    return db.get(User, sess.user_id) if sess else None


def end_session(db: Session, response: Response, sess: WebSession) -> None:
    sess.revoked = True
    db.commit()
    response.delete_cookie(settings.cookie_name, path="/")
