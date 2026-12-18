"""Site Scan API. All network work happens in the isolated scanner worker.

Anyone may run passive checks on any site (they only make the requests any visitor would).
Probing for exposed files needs proof of ownership (DNS TXT or a file on the site).
"""
import secrets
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
from app.modules.sitescan.hosts import normalize_host
from app.modules.sitescan.models import Site, SiteScan

router = APIRouter(prefix="/api/sites", tags=["sites"])

MAX_SITES = 10
MIN_INTERVAL = timedelta(minutes=2)
KEEP_SCANS = 20


class NewSite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str = Field(max_length=300)


def _site(db: Session, sid: str, user: User) -> Site:
    s = db.get(Site, sid)
    if not s or s.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
    return s


def _latest(db: Session, sid: str, deep: bool | None = None) -> SiteScan | None:
    q = select(SiteScan).where(SiteScan.site_id == sid)
    if deep is not None:
        q = q.where(SiteScan.deep.is_(deep))
    return db.scalar(q.order_by(SiteScan.created_at.desc()).limit(1))


def _site_out(db: Session, s: Site) -> dict:
    last = _latest(db, s.id)
    return {
        "id": s.id, "host": s.host, "verified": s.verified, "verified_method": s.verified_method,
        "verify": None if s.verified else {
            "token": s.verify_token,
            "dns_name": f"_aegis-verify.{s.host}", "dns_value": f"aegis-verify={s.verify_token}",
            "file_url": f"https://{s.host}/.well-known/aegis-verify.txt", "file_body": f"aegis-verify={s.verify_token}",
        },
        "last": {"score": last.score, "grade": last.grade, "at": last.created_at.isoformat(), "deep": last.deep} if last else None,
    }


def _scanner(path: str, body: dict, timeout: float) -> dict:
    s = get_settings()
    if not s.scanner_url or not s.effective_scanner_token:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Site Scan is not available right now")
    try:
        r = httpx.post(f"{s.scanner_url}{path}", json=body, headers={"X-Scanner-Token": s.effective_scanner_token}, timeout=timeout)
    except httpx.HTTPError:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Site Scan is not available right now")
    if r.status_code == 422:
        detail = r.json().get("detail")
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail if isinstance(detail, str) else "We couldn't scan that address")
    if r.status_code != 200:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Site Scan is not available right now")
    return r.json()


@router.get("")
def list_sites(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [_site_out(db, s) for s in db.scalars(select(Site).where(Site.user_id == user.id).order_by(Site.created_at))]


@router.post("", status_code=201)
def add_site(body: NewSite, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        host = normalize_host(body.host)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))
    if db.scalar(select(func.count()).select_from(Site).where(Site.user_id == user.id)) >= MAX_SITES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"You can add up to {MAX_SITES} websites")
    s = Site(user_id=user.id, host=host, verify_token=secrets.token_urlsafe(24))
    db.add(s)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "You've already added that website")
    record(db, "site.added", "success", request, user_id=user.id, details={"host": host})
    return _site_out(db, s)


@router.delete("/{sid}", status_code=204)
def delete_site(sid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _site(db, sid, user)
    host = s.host
    db.delete(s)
    db.commit()
    record(db, "site.removed", "success", request, user_id=user.id, details={"host": host})
    return Response(status_code=204)


@router.post("/{sid}/verify", dependencies=[Depends(rate_limit("site_verify", "rate_limit_auth"))])
def verify_site(sid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _site(db, sid, user)
    if s.verified:
        return _site_out(db, s)
    method = _scanner("/site-verify", {"host": s.host, "token": s.verify_token}, 20).get("method")
    if not method:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "We couldn't find the verification record yet. DNS changes can take a few minutes, so try again shortly.")
    s.verified, s.verified_method, s.verify_failures = True, method, 0
    db.commit()
    record(db, "site.verified", "success", request, user_id=user.id, details={"host": s.host, "method": method})
    return _site_out(db, s)


GRADES = "ABCDF"


MAX_VERIFY_FAILURES = 2


def _still_owned(db: Session, s: Site) -> bool:
    """Fresh proof of ownership before every deep scan (a stored flag goes stale when a domain
    changes hands). The first failure suppresses deep checks; MAX_VERIFY_FAILURES in a row
    clears the verification. A success resets the count."""
    if not s.verified:
        return False
    try:
        method = _scanner("/site-verify", {"host": s.host, "token": s.verify_token}, 20).get("method")
    except HTTPException:
        method = None  # scanner trouble counts as "not proven"; deep checks are skipped, never assumed
    if method:
        s.verify_failures, s.verified_method = 0, method
        db.commit()
        return True
    s.verify_failures = (s.verify_failures or 0) + 1
    if s.verify_failures >= MAX_VERIFY_FAILURES:
        from app.modules.alerts.service import notify

        s.verified, s.verified_method, s.verify_failures = False, None, 0
        db.commit()
        record(db, "site.verification_lost", "success", None, user_id=s.user_id, details={"host": s.host})
        # Generic text: alerts leave the app, so the host stays in-app (ALERTS.md, Privacy).
        notify(db, s.user_id, "site.unverified", "medium", "We couldn't confirm you still own one of your websites",
               "Our ownership check failed twice in a row, so the extra owner-only checks are paused. "
               "Open Site Scan to see which site and verify it again.", "/sites",
               dedupe_key=s.id, dedupe_minutes=24 * 60)
    else:
        db.commit()
    return False


def perform_scan(db: Session, s: Site) -> SiteScan:
    """Run a scan for a site, store it, prune history, and alert on regressions."""
    deep = _still_owned(db, s)
    prev = _latest(db, s.id, deep=deep)  # compare like with like: passive vs deep coverage
    result = _scanner("/site-scan", {"host": s.host, "deep": deep}, 90)
    if result.get("host") != s.host or not isinstance(result.get("checks"), list):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Site Scan returned an unexpected result")
    scan = SiteScan(site_id=s.id, score=int(result["score"]), grade=str(result["grade"])[:2], deep=deep, result=result)
    db.add(scan)
    db.commit()
    old = db.scalars(select(SiteScan).where(SiteScan.site_id == s.id).order_by(SiteScan.created_at.desc()).offset(KEEP_SCANS)).all()
    for o in old:
        db.delete(o)
    db.commit()
    if prev:
        _alert_regressions(db, s, prev, scan)
    return scan


def _alert_regressions(db: Session, s: Site, prev: SiteScan, scan: SiteScan) -> None:
    from app.modules.alerts.service import notify

    was = {c["id"] for c in prev.result.get("checks", []) if c.get("status") == "fail"}
    new_fails = [c for c in scan.result.get("checks", []) if c.get("status") == "fail" and c["id"] not in was]
    if any(c["category"] == "exposure" for c in new_fails):
        c = next(c for c in new_fails if c["category"] == "exposure")
        notify(db, s.user_id, "site.exposed", "high", f"{s.host}: sensitive file exposed",
               f"{c['title']}. Anyone can download it. Block it on your web server now, then change any passwords "
               "or keys it contained.", "/sites", dedupe_key=f"{s.id}:{c['id']}", dedupe_minutes=24 * 60)
    elif new_fails:
        notify(db, s.user_id, "site.new_problem", "high" if any(c["severity"] == "high" for c in new_fails) else "medium",
               f"{s.host}: new security problem", "New since the last scan: " + "; ".join(c["title"] for c in new_fails[:3]) + ".",
               "/sites", dedupe_key=f"{s.id}:" + ",".join(sorted(c["id"] for c in new_fails)), dedupe_minutes=24 * 60)
    elif GRADES.find(scan.grade) > GRADES.find(prev.grade) >= 0:
        notify(db, s.user_id, "site.grade_drop", "medium", f"{s.host} dropped from {prev.grade} to {scan.grade}",
               f"Its score went from {prev.score} to {scan.score}. Open Site Scan to see what changed.", "/sites",
               dedupe_key=f"{s.id}:{scan.grade}", dedupe_minutes=24 * 60)


@router.post("/{sid}/scan", dependencies=[Depends(rate_limit("site_scan", "rate_limit_scan"))])
def scan_site(sid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _site(db, sid, user)
    last = _latest(db, s.id)
    if last and _aware(last.created_at) > utcnow() - MIN_INTERVAL:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "This site was scanned moments ago. Try again in a couple of minutes.")
    scan = perform_scan(db, s)
    record(db, "site.scanned", "success", request, user_id=user.id, details={"host": s.host, "grade": scan.grade})
    return {**scan.result, "id": scan.id}


@router.get("/{sid}/report")
def latest_report(sid: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _site(db, sid, user)
    last = _latest(db, s.id)
    if not last:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No scan yet")
    return {**last.result, "id": last.id}


@router.get("/{sid}/history")
def history(sid: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _site(db, sid, user)
    rows = db.scalars(select(SiteScan).where(SiteScan.site_id == s.id).order_by(SiteScan.created_at.desc()))
    return [{"id": r.id, "score": r.score, "grade": r.grade, "deep": r.deep, "at": r.created_at.isoformat()} for r in rows]


def site_score(db: Session, user_id: str) -> tuple[int, str | None, int] | None:
    """Average of each site's latest score, plus the worst issue, for the Security Score."""
    sites = db.scalars(select(Site).where(Site.user_id == user_id)).all()
    latest = [l for l in (_latest(db, s.id) for s in sites) if l]
    if not latest:
        return None
    avg = round(sum(l.score for l in latest) / len(latest))
    fails = [c for l in latest for c in l.result.get("checks", []) if c.get("status") == "fail"]
    tip = f"Fix on {latest[0].result.get('host')}: {fails[0]['title']}." if fails else None
    return avg, tip, len(sites)
