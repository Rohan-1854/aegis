from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.scanner_client import scanner_client
from app.core.db import User, get_db
from app.core.security import optional_user, rate_limit
from app.modules.audit.service import record
from app.modules.scamcheck.engine import collect, finalize, online_targets

settings = get_settings()
router = APIRouter(prefix="/api/scamcheck", tags=["scamcheck"])


class ScanRequest(BaseModel):
    content: str = Field(min_length=1)
    source: Literal["paste", "qr"] = "paste"
    online: bool = True  # user can opt out of online lookups


class DomainInfo(BaseModel):
    created: str | None = None
    age_days: int | None = None
    registrar: str | None = None
    error: str | None = None


class ShortLink(BaseModel):
    url: str
    chain: list[str] = []
    destination: str | None = None
    error: str | None = None


class OnlineReply(BaseModel):
    """What the scanner may say. It reads the internet, so its reply is checked before use."""
    domains: dict[str, DomainInfo] = {}
    short_links: list[ShortLink] = []
    safe_browsing: dict[str, list[str]] | None = None


def run_online_checks(targets: dict) -> tuple[dict | None, dict]:
    """Ask the isolated scanner worker. Never fails the scan: falls back to offline."""
    if not any(targets.values()):
        return None, {"checked": False, "reason": "nothing_to_check"}
    if not settings.scanner_url or not settings.effective_scanner_token:
        return None, {"checked": False, "reason": "disabled"}
    try:
        with scanner_client(settings.scanner_timeout_seconds) as client:
            r = client.post("/enrich", json=targets)
        r.raise_for_status()
        data = OnlineReply.model_validate_json(r.content).model_dump()
    except (httpx.HTTPError, ValidationError):
        return None, {"checked": False, "reason": "unavailable"}
    return data, {
        "checked": True,
        "domains": data["domains"],
        "short_links": data["short_links"],
        "safe_browsing": data["safe_browsing"] is not None,
    }


@router.post("", dependencies=[Depends(rate_limit("scan", "rate_limit_scan"))])
def scan(body: ScanRequest, request: Request, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    if len(body.content.encode()) > settings.scamcheck_max_input:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "That's too long. Paste just the message or email.")
    collected = collect(body.content, body.source)
    online, online_status = (None, {"checked": False, "reason": "opted_out"})
    if body.online:
        online, online_status = run_online_checks(online_targets(collected))
    result = finalize(collected, online, online_status)
    if user:
        # Privacy: we log that a check happened and its verdict, never the message itself.
        record(db, "scamcheck.run", "success", request, user_id=user.id,
               details={"verdict": result.verdict, "score": result.score, "source": body.source})
    return result.to_dict()
