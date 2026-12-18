"""Breach check relay and vault-health summary.

Breach check: the browser sends only the first 5 hex chars of a password's SHA-1;
the isolated scanner asks HIBP (padded); the browser compares the rest locally.
Vault health: the browser computes counts locally and stores only the numbers.
"""
import re

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import User, get_db, utcnow
from app.core.security import current_user, rate_limit
from app.modules.vault.models import VaultHealth

router = APIRouter(prefix="/api/vault", tags=["vault-health"])
PREFIX = re.compile(r"^[0-9A-F]{5}$")


@router.get("/breach/{prefix}", dependencies=[Depends(rate_limit("vault_breach", "rate_limit_breach"))])
def breach_range(prefix: str, _: User = Depends(current_user)):
    if not PREFIX.match(prefix):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Expected 5 uppercase hex characters")
    s = get_settings()
    if not s.scanner_url or not s.effective_scanner_token:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Breach check is not available right now")
    try:
        r = httpx.post(f"{s.scanner_url}/pwned-range", json={"prefix": prefix},
                       headers={"X-Scanner-Token": s.effective_scanner_token}, timeout=s.scanner_timeout_seconds)
        r.raise_for_status()
        return {"range": r.json()["range"]}
    except (httpx.HTTPError, ValueError, KeyError):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Breach check is not available right now")


class HealthIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    score: int = Field(ge=0, le=100)
    total: int = Field(ge=0, le=100_000)
    weak: int = Field(ge=0, le=100_000)
    reused: int = Field(ge=0, le=100_000)
    breached: int = Field(ge=0, le=100_000)
    expiring: int = Field(ge=0, le=100_000)
    breach_checked: bool


@router.put("/health")
def put_health(body: HealthIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    h = db.get(VaultHealth, user.id) or VaultHealth(user_id=user.id)
    before = h.breached if h.breach_checked else 0
    for k, v in body.model_dump().items():
        setattr(h, k, v)
    h.updated_at = utcnow()
    db.add(h)
    db.commit()
    if body.breach_checked and body.breached > (before or 0):
        from app.modules.alerts.service import notify

        notify(db, user.id, "vault.breached", "high", "A password in your Vault appeared in a data breach",
               "Change it on that website now (and anywhere else you used it). Open your Vault's health panel to see which one.",
               "/vault", dedupe_key=str(body.breached), dedupe_minutes=24 * 60)
    return {"ok": True}


def health_of(db: Session, user_id: str) -> dict | None:
    h = db.get(VaultHealth, user_id)
    if not h:
        return None
    return {"score": h.score, "total": h.total, "weak": h.weak, "reused": h.reused, "breached": h.breached,
            "expiring": h.expiring, "breach_checked": h.breach_checked, "updated_at": h.updated_at.isoformat()}


@router.get("/health")
def get_health(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return health_of(db, user.id)


# ------------------------------------------------------------------ Security Score
score_router = APIRouter(prefix="/api", tags=["score"])


@score_router.get("/score")
def security_score(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """0-100 from what the server can know without reading any secret. Site Scan, Home Net
    and the other modules add their parts as they ship."""
    from sqlalchemy import func, select

    from app.core.db import Credential
    from app.modules.vault.models import EmergencyGrant, UnlockMethod, UserKeys

    passkeys = db.scalar(select(func.count()).select_from(Credential).where(Credential.user_id == user.id)) or 0
    vault = db.get(UserKeys, user.id) is not None
    prf = db.scalar(select(func.count()).select_from(UnlockMethod).where(UnlockMethod.user_id == user.id, UnlockMethod.type == "prf")) or 0
    contact = db.scalar(select(func.count()).select_from(EmergencyGrant).where(
        EmergencyGrant.owner_id == user.id, EmergencyGrant.status.in_(("active", "requested")))) or 0
    h = health_of(db, user.id)

    parts = [
        {"id": "passkeys", "label": "Backup passkey", "max": 15, "points": 15 if passkeys >= 2 else 5 if passkeys else 0,
         "tip": None if passkeys >= 2 else "Add a second passkey (e.g. your phone) so you're never locked out."},
        {"id": "vault", "label": "Vault set up", "max": 10, "points": 10 if vault else 0,
         "tip": None if vault else "Set up your Vault to keep passwords, cards and ID scans safe."},
        {"id": "prf", "label": "Fingerprint unlock", "max": 10, "points": 10 if prf else 0,
         "tip": None if prf or not vault else "Turn on fingerprint / face unlock for your Vault."},
        {"id": "emergency", "label": "Emergency contact", "max": 10, "points": 10 if contact else 0,
         "tip": None if contact or not vault else "Add a trusted emergency contact for your Vault."},
    ]
    if h:
        pts = round(h["score"] * 55 / 100)
        issues = [f"{h['breached']} breached" if h["breached"] else "", f"{h['reused']} reused" if h["reused"] else "",
                  f"{h['weak']} weak" if h["weak"] else "", f"{h['expiring']} expiring" if h["expiring"] else ""]
        tip = ("Fix: " + ", ".join(i for i in issues if i) + " in your Vault.") if any(issues) else (
            None if h["breach_checked"] else "Run a breach check in your Vault.")
        parts.append({"id": "health", "label": "Vault health", "max": 55, "points": pts, "tip": tip})
    else:
        parts.append({"id": "health", "label": "Vault health", "max": 55, "points": 0,
                      "tip": "Open your Vault and run a health check." if vault else None})
    from app.modules.sitescan.routes import site_score

    site = site_score(db, user.id)
    if site:
        avg, tip, _n = site
        parts.append({"id": "site", "label": "Website security", "max": 40, "points": round(avg * 40 / 100),
                      "tip": tip or (None if avg >= 90 else "Open Site Scan to see how to raise your website's grade.")})
    from app.modules.codeguard.routes import code_score

    code = code_score(db, user.id)
    if code:
        avg, tip = code
        parts.append({"id": "code", "label": "Code security", "max": 30, "points": round(avg * 30 / 100),
                      "tip": tip or (None if avg >= 90 else "Open Code Guard to see how to raise your repository's grade.")})
    raw, raw_max = sum(p["points"] for p in parts), sum(p["max"] for p in parts)
    return {"score": round(100 * raw / raw_max) if raw_max else 0, "max": 100, "parts": parts}
