"""Site Scan API. All network work happens in the isolated scanner worker.

Anyone may run passive checks on any site (they only make the requests any visitor would).
Probing for exposed files needs proof of ownership (DNS TXT or a file on the site).
"""
import json
import secrets
from datetime import timedelta

import httpx
from redis.exceptions import RedisError
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.scanner_client import scanner_client
from app.core.db import User, get_db, utcnow
from app.core.security import _aware, current_user, limiter, rate_limit
from app.modules.audit.service import record
from app.modules.sitescan import schema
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


# The scanner is untrusted (it parses the internet), so its reply is bounded before decoding,
# must be a JSON object, and its error text is never relayed unless it is one we wrote.
MAX_REPLY = 256_000
SCANNER_MESSAGES = {"We couldn't reach that website. Check the address."}
# The scanner's connection budget for this website is spent (scanner/netguard.py ConnectionBudget).
# Generic on purpose: it doesn't say whether other accounts scan the same site.
BUSY = "This website was scanned recently. Try again later."
_transport: httpx.BaseTransport | None = None  # tests inject httpx.MockTransport


def _unavailable() -> HTTPException:
    return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Site Scan is not available right now")


def _scanner(path: str, body: dict, timeout: float) -> dict:
    raw = bytearray()
    try:  # TLS pinned to the internal CA, no redirects, fail closed (scanner_client.py)
        with scanner_client(timeout, _transport) as client, \
                client.stream("POST", path, json=body) as r:
            if r.headers.get("content-encoding", "identity") != "identity":
                raise _unavailable()  # no decompression of untrusted bytes
            for chunk in r.iter_bytes():  # identity only (checked above), so these are wire bytes
                if len(raw) + len(chunk) > MAX_REPLY:  # check before growing the buffer
                    raise _unavailable()
                raw += chunk
            code = r.status_code
    except httpx.HTTPError:
        raise _unavailable() from None
    try:
        reply = json.loads(raw)
    except (ValueError, RecursionError):  # malformed, or nested deep enough to exhaust the decoder
        raise _unavailable() from None
    if not isinstance(reply, dict):
        raise _unavailable()
    if code == 422:
        detail = reply.get("detail")
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                            detail if isinstance(detail, str) and detail in SCANNER_MESSAGES
                            else "We couldn't scan that address")
    if code == 429:  # budget: nothing is stored; a blocked proof is UNAVAILABLE, never proof loss
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, BUSY)
    if code != 200:
        raise _unavailable()
    return reply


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


VERIFY_METHODS = ("dns", "file")
UNAVAILABLE = object()
HOST_WINDOW = 3600


def _reserve_host(kind: str, host: str) -> None:
    """Layer A: charge this website's shared budget before any outbound work (the scanner's own
    per-connection budget is layer B). Shared by every account and by scheduled rescans; over
    budget is the same generic BUSY as layer B, and the limiter being down fails closed."""
    s = get_settings()
    limit = s.site_host_scans_per_hour if kind == "scan" else s.site_host_verifies_per_hour
    try:
        retry = limiter.retry_after(f"scan_host:{kind}:{host}", limit, HOST_WINDOW)
    except RedisError:
        raise _unavailable() from None
    if retry:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, BUSY)


def _proof(s: Site) -> str | None | object:
    """Ask the scanner for proof of ownership. Strict contract: only an exact supported method
    counts as proof; None means "no proof found"; anything else (malformed reply, scanner down)
    is UNAVAILABLE and never authorises deep work."""
    try:
        reply = _scanner("/site-verify", {"host": s.host, "token": s.verify_token}, 20)
    except HTTPException:
        return UNAVAILABLE
    if not isinstance(reply, dict) or set(reply) != {"method"}:
        return UNAVAILABLE
    method = reply["method"]
    if method is None:
        return None
    if isinstance(method, str) and method in VERIFY_METHODS:
        return method
    return UNAVAILABLE


@router.post("/{sid}/verify", dependencies=[Depends(rate_limit("site_verify", "rate_limit_auth"))])
def verify_site(sid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _site(db, sid, user)
    if s.verified:
        return _site_out(db, s)
    _reserve_host("verify", s.host)
    method = _proof(s)
    if method is UNAVAILABLE:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Site Scan is not available right now")
    if method is None:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "We couldn't find the verification record yet. DNS changes can take a few minutes, so try again shortly.")
    s.verified, s.verified_method, s.verify_failures = True, method, 0
    db.commit()
    record(db, "site.verified", "success", request, user_id=user.id, details={"host": s.host, "method": method})
    return _site_out(db, s)


GRADES = "ABCDF"


MAX_VERIFY_FAILURES = 2


def _still_owned(db: Session, s: Site, *, worker_role: bool = False) -> bool:
    """Fresh proof of ownership before every deep scan (a stored flag goes stale when a domain
    changes hands). The first failed proof suppresses deep checks; MAX_VERIFY_FAILURES in a row
    clears the verification; a success resets the count. If the check itself can't run (scanner
    down, malformed reply) the scan is passive but the count is untouched: our own outage is not
    evidence that the owner lost the domain."""
    if not s.verified:
        return False
    method = _proof(s)
    if method is UNAVAILABLE:
        record(db, "site.verify_unavailable", "failure", None, user_id=s.user_id, details={"host": s.host})
        return False
    if method is not None:
        if worker_role:
            valid = db.scalar(select(func.aegis_proof_ok(s.id, method)))
            db.commit()
            db.refresh(s)
            return bool(valid and s.verified)
        s.verify_failures, s.verified_method = 0, method
        db.commit()
        return True
    # Atomic increment: a manual scan and the weekly rescan may fail at the same moment.
    if worker_role:
        failures = db.scalar(select(func.aegis_proof_failed(s.id)))
    else:
        failures = db.scalar(update(Site).where(Site.id == s.id, Site.verified.is_(True))
                             .values(verify_failures=Site.verify_failures + 1).returning(Site.verify_failures))
    if not failures or failures < MAX_VERIFY_FAILURES:
        db.commit()
        db.refresh(s)
        return False
    # Only one concurrent caller wins the un-verify (and sends the alert).
    if worker_role:
        won = db.scalar(select(func.aegis_unverify(s.id)))
    else:
        won = db.execute(update(Site).where(Site.id == s.id, Site.verified.is_(True),
                                             Site.verify_failures >= MAX_VERIFY_FAILURES)
                         .values(verified=False, verified_method=None, verify_failures=0)).rowcount
    db.commit()
    db.refresh(s)
    if won:
        from app.modules.alerts.service import notify

        record(db, "site.verification_lost", "success", None, user_id=s.user_id, details={"host": s.host})
        # Generic text: alerts leave the app, so the host stays in-app (ALERTS.md, Privacy).
        notify(db, s.user_id, "site.unverified", "medium", "We couldn't confirm you still own one of your websites",
               "Our ownership check failed twice in a row, so the extra owner-only checks are paused. "
               "Open Site Scan to see which site and verify it again.", "/sites",
               dedupe_key=s.id, dedupe_minutes=24 * 60)
    return False


def perform_scan(db: Session, s: Site, *, scheduled: bool = False) -> SiteScan:
    """Run a scan for a site, store it, prune history, and alert on regressions."""
    _reserve_host("scan", s.host)  # before the fresh-proof check: that is outbound work too
    worker_role = scheduled and db.get_bind().dialect.name == "postgresql"
    deep = _still_owned(db, s, worker_role=worker_role)
    prev = _latest(db, s.id, deep=deep)  # compare like with like: passive vs deep coverage
    parsed = schema.parse(_scanner("/site-scan", {"host": s.host, "deep": deep}, 90), s.host, deep)
    if parsed is None:  # strict contract: nothing outside it is stored or shown (schema.py)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Site Scan returned an unexpected result")
    scan = SiteScan(site_id=s.id, score=parsed.score, grade=parsed.grade, deep=deep, result=parsed.model_dump(mode="json"))
    db.add(scan)
    db.commit()
    if worker_role:
        db.execute(select(func.aegis_prune_reports(s.id)))
    else:
        old = db.scalars(select(SiteScan).where(SiteScan.site_id == s.id)
                         .order_by(SiteScan.created_at.desc(), SiteScan.id.desc()).offset(KEEP_SCANS)).all()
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
