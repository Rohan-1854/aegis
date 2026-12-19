"""Code Guard API. Repository content is read only by the isolated scanner."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import timedelta
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.db import User, get_db, utcnow
from app.core.security import _aware, current_user, rate_limit
from app.modules.audit.service import record
from app.modules.codeguard import scanner_client
from app.modules.codeguard.models import CodeGuardRepo, CodeGuardReport

router = APIRouter(prefix="/api/code", tags=["code"])

MAX_REPOS = 10
KEEP_REPORTS = 5
MAX_REPORT_JSON_BYTES = 1024 * 1024
CHALLENGE_TTL = timedelta(hours=24)
VERIFY_TTL = timedelta(days=90)
REPORT_FRESHNESS = timedelta(days=8)
OWNER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\Z")
REPO_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\Z")


class NewRepo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repo: str = Field(min_length=1, max_length=300)


class ScanOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    osv_opt_in: StrictBool = False


def _parse_repo(raw: str) -> str:
    """Accept owner/name or a GitHub HTTPS URL, returning a lowercase owner/name."""
    value = raw.strip()
    if not value or len(value) > 300:
        raise ValueError("Use the form owner/repository or a GitHub repository URL.")
    if "://" in value or value.lower().startswith(("github.com/", "www.github.com/")):
        if "://" not in value:
            value = "https://" + value
        try:
            parsed = urlsplit(value)
            host, port = parsed.hostname, parsed.port
        except ValueError:
            raise ValueError("Only GitHub HTTPS repository URLs are supported.") from None
        if (parsed.scheme != "https" or (host or "").lower() not in {"github.com", "www.github.com"}
                or parsed.username or parsed.password or port is not None or parsed.query or parsed.fragment):
            raise ValueError("Only GitHub HTTPS repository URLs are supported.")
        parts = parsed.path.strip("/").split("/")
        if len(parts) < 2:
            raise ValueError("Use the form owner/repository or a GitHub repository URL.")
        owner, name = parts[0], parts[1]
    else:
        parts = value.split("/")
        if len(parts) != 2:
            raise ValueError("Use the form owner/repository or a GitHub repository URL.")
        owner, name = parts
    if name.endswith(".git"):
        name = name[:-4]
    if not OWNER_RE.fullmatch(owner) or not REPO_RE.fullmatch(name) or name in {".", ".."}:
        raise ValueError("That doesn't look like a GitHub repository.")
    return f"{owner}/{name}".lower()


def _repo(db: Session, rid: str, user: User) -> CodeGuardRepo:
    row = db.get(CodeGuardRepo, rid)
    if not row or row.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    return row


def _repo_for_update(db: Session, rid: str, user: User) -> CodeGuardRepo:
    row = db.scalar(select(CodeGuardRepo).where(CodeGuardRepo.id == rid).with_for_update())
    if not row or row.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    return row


def _latest(db: Session, rid: str) -> CodeGuardReport | None:
    return db.scalar(select(CodeGuardReport).where(CodeGuardReport.integration_id == rid)
                     .order_by(CodeGuardReport.created_at.desc(), CodeGuardReport.id.desc()).limit(1))


def _latest_complete(db: Session, rid: str) -> CodeGuardReport | None:
    return db.scalar(select(CodeGuardReport).where(CodeGuardReport.integration_id == rid,
                                                    CodeGuardReport.complete.is_(True))
                     .order_by(CodeGuardReport.created_at.desc(), CodeGuardReport.id.desc()).limit(1))


def _serialized_report_size(result: dict) -> int:
    return len(json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))


def _report_fits_storage_limit(result: dict) -> bool:
    return _serialized_report_size(result) <= MAX_REPORT_JSON_BYTES


def _visible(row: CodeGuardRepo, now=None) -> bool:
    now = now or utcnow()
    return (row.state == "verified" and row.verification_expires_at is not None
            and _aware(row.verification_expires_at) > now and row.last_proved_at is not None
            and _aware(row.last_proved_at) >= now - REPORT_FRESHNESS)


def _out(db: Session, row: CodeGuardRepo) -> dict:
    last = _latest(db, row.id) if _visible(row) else None
    if last and _aware(last.created_at) < utcnow() - REPORT_FRESHNESS:
        last = None
    effective_state = row.state
    if effective_state == "pending" and _aware(row.challenge_expires_at) <= utcnow():
        effective_state = "expired"
    if row.state == "verified" and row.verification_expires_at and _aware(row.verification_expires_at) <= utcnow():
        effective_state = "expired"
    return {
        "id": row.id,
        "repo": row.full_name,
        "url": f"https://github.com/{row.full_name}",
        "state": effective_state,
        "challenge_expires_at": row.challenge_expires_at.isoformat(),
        "verification_expires_at": row.verification_expires_at.isoformat() if row.verification_expires_at else None,
        "last": ({"score": last.result.get("score"), "grade": last.result.get("grade"),
                  "complete": last.complete, "at": _aware(last.created_at).isoformat()} if last else None),
    }


def _new_challenge() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode("ascii")).hexdigest()


def _proof_once(row: CodeGuardRepo, token: str) -> dict:
    return {
        "token": token,
        "path": ".well-known/aegis-verify.txt",
        "body": f"aegis-verify={token}\n",
        "expires_at": _aware(row.challenge_expires_at).isoformat(),
    }


def _state_conflict() -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, "Reissue the repository proof before checking it.")


def _snapshot(row: CodeGuardRepo) -> tuple:
    return row.full_name, row.challenge_digest, row.repo_id, row.owner_id, row.state, row.updated_at


def _same(row: CodeGuardRepo, snap: tuple) -> bool:
    return _snapshot(row) == snap


def _loss_alert(db: Session, row: CodeGuardRepo, request: Request | None) -> None:
    from app.modules.alerts.service import notify

    record(db, "codeguard.proof_lost", "success", request, user_id=row.user_id,
           details={"repo": row.full_name})
    notify(db, row.user_id, "codeguard.proof_lost", "medium", "We couldn't confirm a repository",
           "Code Guard paused its findings because it could not confirm the repository's verification proof. "
           "Reissue the proof and verify it again to restore checks.", "/code",
           dedupe_key=row.id, dedupe_minutes=24 * 60)


def _mark_unavailable(db: Session, rid: str, user: User, snap: tuple) -> None:
    row = _repo(db, rid, user)
    if _same(row, snap) and row.state in {"verified", "unavailable"}:
        row.state = "unavailable"
        row.updated_at = utcnow()
        db.commit()
    else:
        db.rollback()


def _mark_lost(db: Session, rid: str, user: User, request: Request, snap: tuple) -> None:
    row = _repo(db, rid, user)
    if not _same(row, snap) or row.state not in {"verified", "unavailable"}:
        db.rollback()
        raise _state_conflict()
    first_loss = row.state != "lost"
    row.state = "lost"
    row.updated_at = utcnow()
    db.commit()
    if first_loss:
        _loss_alert(db, row, request)


def _scanner_failure(db: Session, rid: str, user: User, request: Request, snap: tuple, exc: Exception):
    if isinstance(exc, scanner_client.Busy):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Code Guard is busy. Try again later.") from None
    if isinstance(exc, scanner_client.InvalidRepo):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "We couldn't check that public repository.") from None
    if isinstance(exc, scanner_client.ProofLost):
        _mark_lost(db, rid, user, request, snap)
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Repository verification was lost. Reissue its proof.") from None
    if isinstance(exc, scanner_client.Unavailable):
        _mark_unavailable(db, rid, user, snap)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "Code Guard is not available right now. Findings are hidden until a check succeeds.") from None
    raise exc


def _expired(row: CodeGuardRepo) -> bool:
    return row.verification_expires_at is None or _aware(row.verification_expires_at) <= utcnow()


def _failed_check_ids(result: dict | None) -> set[str]:
    return {c.get("id") for c in (result.get("checks", []) if result else [])
            if isinstance(c, dict) and c.get("status") == "fail" and isinstance(c.get("id"), str)}


def _alert_new_findings(db: Session, row: CodeGuardRepo, previous_fail_ids: set[str], current: dict) -> None:
    if not current.get("complete"):
        return
    fresh = [c for c in current.get("checks", [])
             if isinstance(c, dict) and c.get("status") == "fail" and c.get("severity") == "high"
             and c.get("id") not in previous_fail_ids]
    if not fresh:
        return
    from app.modules.alerts.service import notify

    # Keep user-controlled repository paths and scanner text inside the authenticated app report.
    notify(db, row.user_id, "codeguard.new_finding", "high", "Code Guard found a new high-risk issue",
           "A recent repository check found a new high-risk issue. Open Code Guard to review the details and fix.",
           "/code", dedupe_key=f"{row.id}:" + ",".join(sorted(c["id"] for c in fresh))[:80],
           dedupe_minutes=24 * 60)


@router.get("")
def list_repos(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(CodeGuardRepo).where(CodeGuardRepo.user_id == user.id)
                      .order_by(CodeGuardRepo.created_at, CodeGuardRepo.id)).all()
    return [_out(db, row) for row in rows]


@router.post("", status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("codeguard_add", "rate_limit_auth"))])
def add_repo(body: NewRepo, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        full_name = _parse_repo(body.repo)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    if db.scalar(select(func.count()).select_from(CodeGuardRepo).where(CodeGuardRepo.user_id == user.id)) >= MAX_REPOS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"You can add up to {MAX_REPOS} repositories")
    now = utcnow()
    token, digest = _new_challenge()
    row = CodeGuardRepo(user_id=user.id, full_name=full_name, challenge_digest=digest,
                        challenge_expires_at=now + CHALLENGE_TTL, state="pending", created_at=now, updated_at=now)
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "You've already added that repository") from None
    record(db, "codeguard.added", "success", request, user_id=user.id, details={"repo": full_name})
    out = _out(db, row)
    out["proof"] = _proof_once(row, token)
    return out


@router.post("/{rid}/challenge", dependencies=[Depends(rate_limit("codeguard_challenge", "rate_limit_auth"))])
def reissue_challenge(rid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = _repo(db, rid, user)
    token, digest = _new_challenge()
    now = utcnow()
    db.execute(delete(CodeGuardReport).where(CodeGuardReport.integration_id == row.id))
    row.challenge_digest = digest
    row.challenge_expires_at = now + CHALLENGE_TTL
    row.repo_id = row.owner_id = None
    row.state = "pending"
    row.verified_at = row.verification_expires_at = row.last_proved_at = None
    row.last_authorized_sha = None
    row.updated_at = now
    db.commit()
    record(db, "codeguard.challenge_reissued", "success", request, user_id=user.id,
           details={"repo": row.full_name})
    out = _out(db, row)
    out["proof"] = _proof_once(row, token)
    return out


@router.post("/{rid}/verify", dependencies=[Depends(rate_limit("codeguard_verify", "rate_limit_auth"))])
def verify_repo(rid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = _repo(db, rid, user)
    now = utcnow()
    if row.state == "pending" and _aware(row.challenge_expires_at) <= now:
        row.state = "expired"
        row.updated_at = now
        db.commit()
        raise _state_conflict()
    if row.state not in {"pending", "verified", "unavailable"}:
        raise _state_conflict()
    if row.state != "pending" and _expired(row):
        row.state = "expired"
        row.updated_at = now
        db.commit()
        raise _state_conflict()
    snap = _snapshot(row)
    repo_id = row.repo_id
    owner_id = row.owner_id
    digest = row.challenge_digest
    full_name = row.full_name
    db.rollback()  # never hold a database transaction open during scanner/network work
    try:
        result = scanner_client.verify(full_name, digest, repo_id=repo_id)
    except scanner_client.CodeGuardError as exc:
        _scanner_failure(db, rid, user, request, snap, exc)
    # Recheck state under a row lock after scanner work; a concurrent reissue must win cleanly.
    current = _repo_for_update(db, rid, user)
    if not _same(current, snap):
        db.rollback()
        raise _state_conflict()
    if not result["verified"]:
        if repo_id is not None:
            _mark_lost(db, rid, user, request, snap)
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Repository verification was lost. Reissue its proof.")
        raise HTTPException(status.HTTP_409_CONFLICT, "We couldn't find the proof file yet. Add it and try again.")
    if result["full_name"].casefold() != full_name.casefold() or (owner_id is not None and result["owner_id"] != owner_id):
        if repo_id is not None:
            _mark_lost(db, rid, user, request, snap)
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Repository verification was lost. Reissue its proof.")
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Code Guard returned an unexpected repository identity.")
    now = utcnow()
    if repo_id is None:
        current.repo_id = result["repo_id"]
        current.owner_id = result["owner_id"]
        current.verified_at = now
        current.verification_expires_at = now + VERIFY_TTL
    current.state = "verified"
    current.last_proved_at = now
    current.last_authorized_sha = result["sha"]
    current.challenge_expires_at = min(_aware(current.challenge_expires_at), now)
    current.updated_at = now
    db.commit()
    record(db, "codeguard.verified", "success", request, user_id=user.id,
           details={"repo": current.full_name})
    return _out(db, current)


@router.delete("/{rid}", status_code=status.HTTP_204_NO_CONTENT,
               dependencies=[Depends(rate_limit("codeguard_remove", "rate_limit_auth"))])
def delete_repo(rid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = _repo(db, rid, user)
    name = row.full_name
    db.delete(row)
    db.commit()
    record(db, "codeguard.removed", "success", request, user_id=user.id, details={"repo": name})
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{rid}/scan", dependencies=[Depends(rate_limit("codeguard_scan", "rate_limit_scan"))])
def scan_repo(rid: str, request: Request, options: ScanOptions | None = None,
              user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = _repo(db, rid, user)
    now = utcnow()
    if row.state not in {"verified", "unavailable"}:
        raise HTTPException(status.HTTP_409_CONFLICT, "Verify this repository before checking it.")
    if _expired(row):
        row.state = "expired"
        row.updated_at = now
        db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, "Repository verification expired. Reissue its proof.")
    snap = _snapshot(row)
    full_name, digest, repo_id, owner_id = row.full_name, row.challenge_digest, row.repo_id, row.owner_id
    previous_row = _latest_complete(db, row.id)
    # Keep only stable IDs; no ORM object or report payload survives rollback/retention cleanup.
    previous_fail_ids = _failed_check_ids(previous_row.result if previous_row else None)
    del previous_row
    db.rollback()
    try:
        result = scanner_client.scan(full_name, repo_id, owner_id, digest,
                                     osv_opt_in=options.osv_opt_in if options else False)
    except scanner_client.CodeGuardError as exc:
        _scanner_failure(db, rid, user, request, snap, exc)
    # Serialize report insertion and retention for this integration. Without the row lock,
    # simultaneous scans could each prune the same oldest row and exceed KEEP_REPORTS.
    current = _repo_for_update(db, rid, user)
    if not _same(current, snap) or current.state not in {"verified", "unavailable"}:
        db.rollback()
        raise _state_conflict()
    now = utcnow()
    if _expired(current):
        current.state = "expired"
        current.updated_at = now
        db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, "Repository verification expired. Reissue its proof.")
    if result["repo_id"] != current.repo_id or result["repo"].casefold() != current.full_name.casefold():
        snap_now = _snapshot(current)
        _mark_lost(db, rid, user, request, snap_now)
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Repository identity changed. Reissue its proof.")
    stored = _report_fits_storage_limit(result)
    report = None
    current.state = "verified"
    current.last_proved_at = now
    current.last_authorized_sha = result["commit"]
    current.updated_at = now
    if stored:
        report = CodeGuardReport(integration_id=current.id, user_id=user.id, commit_sha=result["commit"],
                                 complete=result["complete"], result=result, created_at=now)
        db.add(report)
        db.flush()
        old_rows = db.scalars(select(CodeGuardReport).where(CodeGuardReport.integration_id == current.id)
                              .order_by(CodeGuardReport.created_at.desc(), CodeGuardReport.id.desc())
                              .offset(KEEP_REPORTS)).all()
        for old in old_rows:
            db.delete(old)
    else:
        # Never leave an older report looking current after a live proof with no stored result.
        db.execute(delete(CodeGuardReport).where(CodeGuardReport.integration_id == current.id))
    db.commit()
    _alert_new_findings(db, current, previous_fail_ids, result)
    record(db, "codeguard.scanned", "success", request, user_id=user.id,
           details={"repo": current.full_name, "complete": result["complete"]})
    return {**result, "id": report.id if report else None, "stored": stored}


@router.get("/{rid}/report")
def report_repo(rid: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = _repo(db, rid, user)
    if not _visible(row):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No recent verified report")
    report = _latest(db, row.id)
    if not report or _aware(report.created_at) < utcnow() - REPORT_FRESHNESS:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No recent verified report")
    return {**report.result, "id": report.id}
