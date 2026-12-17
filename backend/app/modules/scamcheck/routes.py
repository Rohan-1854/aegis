from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import User, get_db
from app.core.security import optional_user, rate_limit
from app.modules.audit.service import record
from app.modules.scamcheck.engine import analyse

settings = get_settings()
router = APIRouter(prefix="/api/scamcheck", tags=["scamcheck"])


class ScanRequest(BaseModel):
    content: str = Field(min_length=1)


@router.post("", dependencies=[Depends(rate_limit("scan", "rate_limit_scan"))])
def scan(body: ScanRequest, request: Request, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    if len(body.content.encode()) > settings.scamcheck_max_input:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "That's too long. Paste just the message or email.")
    result = analyse(body.content)
    if user:
        # Privacy: we log that a check happened and its verdict, never the message itself.
        record(db, "scamcheck.run", "success", request, user_id=user.id,
               details={"verdict": result.verdict, "score": result.score})
    return result.to_dict()
