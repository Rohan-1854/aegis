"""Code Guard API. Downloading and reading code happens only in the isolated scanner worker."""
from datetime import timedelta

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import User, get_db, utcnow
from app.core.security import _aware, current_user, rate_limit
from app.modules.audit.service import record
from app.modules.codeguard.models import Repo, RepoScan
from scanner.codeguard import parse_repo  # pure function, no network

router = APIRouter(prefix="/api/code", tags=["code"])

MAX_REPOS = 10
MIN_INTERVAL = timedelta(minutes=5)
KEEP_SCANS = 20


class NewRepo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repo: str = Field(max_length=200)


def _repo(db: Session, rid: str, user: User) -> Repo:
    r = db.get(Repo, rid)
    if not r or r.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    return r


def _latest(db: Session, rid: str) -> RepoScan | None:
    return db.scalar(select(RepoScan).where(RepoScan.repo_id == rid).order_by(RepoScan.created_at.desc()).limit(1))


def _out(db: Session, r: Repo) -> dict:
    last = _latest(db, r.id)
    return {"id": r.id, "repo": last.result.get("repo") if last else r.full_name, "url": f"https://github.com/{r.full_name}",
            "last": {"score": last.score, "grade": last.grade, "at": last.created_at.isoformat()} if last else None}


def _scanner(body: dict) -> dict:
    s = get_settings()
    unavailable = HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Code Guard is not available right now")
    if not s.scanner_url or not s.effective_scanner_token:
        raise unavailable
    try:
        r = httpx.post(f"{s.scanner_url}/code-scan", json=body, headers={"X-Scanner-Token": s.effective_scanner_token}, timeout=180)
    except httpx.HTTPError:
        raise unavailable
    if r.status_code == 422:
        d = r.json().get("detail")
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, d if isinstance(d, str) else "We couldn't check that repository")
    if r.status_code == 502 and "rate" in r.text:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "GitHub is limiting requests right now. Try again in an hour.")
    if r.status_code != 200:
        raise unavailable
    return r.json()


@router.get("")
def list_repos(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [_out(db, r) for r in db.scalars(select(Repo).where(Repo.user_id == user.id).order_by(Repo.created_at))]


@router.post("", status_code=201)
def add_repo(body: NewRepo, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        full = parse_repo(body.repo)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))
    if db.scalar(select(func.count()).select_from(Repo).where(Repo.user_id == user.id)) >= MAX_REPOS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"You can add up to {MAX_REPOS} repositories")
    r = Repo(user_id=user.id, full_name=full.lower())
    db.add(r)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "You've already added that repository")
    record(db, "code.added", "success", request, user_id=user.id, details={"repo": r.full_name})
    return _out(db, r)


@router.delete("/{rid}", status_code=204)
def delete_repo(rid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    r = _repo(db, rid, user)
    name = r.full_name
    db.delete(r)
    db.commit()
    record(db, "code.removed", "success", request, user_id=user.id, details={"repo": name})
    return Response(status_code=204)


def perform_scan(db: Session, r: Repo) -> RepoScan:
    prev = _latest(db, r.id)
    result = _scanner({"repo": r.full_name})
    if str(result.get("repo", "")).lower() != r.full_name or not isinstance(result.get("checks"), list):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Code Guard returned an unexpected result")
    scan = RepoScan(repo_id=r.id, score=int(result["score"]), grade=str(result["grade"])[:2], result=result)
    db.add(scan)
    db.commit()
    for o in db.scalars(select(RepoScan).where(RepoScan.repo_id == r.id).order_by(RepoScan.created_at.desc()).offset(KEEP_SCANS)).all():
        db.delete(o)
    db.commit()
    _alert_new_problems(db, r, prev, scan)
    return scan


def _alert_new_problems(db: Session, r: Repo, prev: RepoScan | None, scan: RepoScan) -> None:
    from app.modules.alerts.service import notify

    was = {c["id"] for c in (prev.result.get("checks", []) if prev else []) if c.get("status") == "fail"}
    new = [c for c in scan.result.get("checks", []) if c.get("status") == "fail" and c["severity"] == "high" and c["id"] not in was]
    if not new:
        return
    secrets_ = [c for c in new if c["category"] == "secrets"]
    if secrets_:
        title, body = f"{r.full_name}: secret found in the code", \
            f"{secrets_[0]['title']}. Revoke or rotate it now: anyone can read a public repository."
    else:
        title, body = f"{r.full_name}: new high-risk problem", "New since the last check: " + "; ".join(c["title"] for c in new[:3]) + "."
    notify(db, r.user_id, "code.problem", "high", title, body, "/code",
           dedupe_key=f"{r.id}:" + ",".join(sorted(c["id"] for c in new))[:120], dedupe_minutes=24 * 60)


@router.post("/{rid}/scan", dependencies=[Depends(rate_limit("code_scan", "rate_limit_scan"))])
def scan_repo(rid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    r = _repo(db, rid, user)
    last = _latest(db, r.id)
    if last and _aware(last.created_at) > utcnow() - MIN_INTERVAL:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "This repository was checked moments ago. Try again in a few minutes.")
    scan = perform_scan(db, r)
    record(db, "code.scanned", "success", request, user_id=user.id, details={"repo": r.full_name, "grade": scan.grade})
    return {**scan.result, "id": scan.id}


@router.get("/{rid}/report")
def report(rid: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    r = _repo(db, rid, user)
    last = _latest(db, r.id)
    if not last:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not checked yet")
    return {**last.result, "id": last.id}


def code_score(db: Session, user_id: str) -> tuple[int, str | None] | None:
    latest = [l for l in (_latest(db, r.id) for r in db.scalars(select(Repo).where(Repo.user_id == user_id))) if l]
    if not latest:
        return None
    avg = round(sum(l.score for l in latest) / len(latest))
    worst = min(latest, key=lambda l: l.score)
    fails = [c for c in worst.result.get("checks", []) if c.get("status") == "fail"]
    return avg, (f"Fix in {worst.result.get('repo')}: {fails[0]['title']}." if fails else None)
