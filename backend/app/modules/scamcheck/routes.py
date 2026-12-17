from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import get_settings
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


def run_online_checks(targets: dict) -> tuple[dict | None, dict]:
    """Ask the isolated scanner worker. Never fails the scan: falls back to offline."""
    if not any(targets.values()):
        return None, {"checked": False, "reason": "nothing_to_check"}
    if not settings.scanner_url or not settings.effective_scanner_token:
        return None, {"checked": False, "reason": "disabled"}
    try:
        r = httpx.post(
            f"{settings.scanner_url}/enrich",
            json=targets,
            headers={"X-Scanner-Token": settings.effective_scanner_token},
            timeout=settings.scanner_timeout_seconds,
        )
        r.raise_for_status()
        data = r.json()
    except (httpx.HTTPError, ValueError):
        return None, {"checked": False, "reason": "unavailable"}
    return data, {
        "checked": True,
        "domains": data.get("domains", {}),
        "short_links": data.get("short_links", []),
        "safe_browsing": data.get("safe_browsing") is not None,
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
