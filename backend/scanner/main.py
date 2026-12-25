"""Aegis scanner worker.

An isolated service that does the risky part of Scam Check: talking to the
internet. It has no database, no user data and no session secrets. In Docker it
is the only container with internet egress, and it can't reach db/redis.

Run locally:  uvicorn scanner.main:app --port 8100
"""
from __future__ import annotations

import hmac
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from scanner import codeguard, intel, sitescan
from scanner.netguard import BlockedRequest, BudgetExceeded

ENV = os.getenv("AEGIS_ENV", "development")
TOKEN = os.getenv("AEGIS_SCANNER_TOKEN") or ("dev-only-scanner-token" if ENV == "development" else "")
GSB_KEY = os.getenv("AEGIS_GSB_API_KEY", "")

app = FastAPI(title="Aegis scanner", docs_url=None, redoc_url=None, openapi_url=None)
log = logging.getLogger("aegis.scanner")
_pool = ThreadPoolExecutor(max_workers=16)


class EnrichRequest(BaseModel):
    # Bounded inputs: the worker can't be turned into a bulk-lookup service.
    domains: list[str] = Field(default_factory=list, max_length=10)
    short_links: list[str] = Field(default_factory=list, max_length=10)
    urls: list[str] = Field(default_factory=list, max_length=20)


def _auth(token: str | None) -> None:
    # Fail closed: without a configured token nobody may call the worker.
    if not TOKEN or not token or not hmac.compare_digest(token.encode(), TOKEN.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unauthorized")


class PwnedRequest(BaseModel):
    prefix: str = Field(pattern=r"^[0-9A-F]{5}$")


@app.post("/pwned-range")
def pwned(body: PwnedRequest, x_scanner_token: str | None = Header(default=None)):
    _auth(x_scanner_token)
    try:
        return {"range": intel.pwned_range(body.prefix)}
    except (BlockedRequest, OSError) as e:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"lookup failed: {type(e).__name__}")


class SiteScanRequest(BaseModel):
    host: str = Field(max_length=300)
    deep: bool = False


class SiteVerifyRequest(BaseModel):
    host: str = Field(max_length=300)
    token: str = Field(pattern=r"^[A-Za-z0-9_-]{20,64}$")


@app.post("/site-scan")
def site_scan(body: SiteScanRequest, x_scanner_token: str | None = Header(default=None)):
    _auth(x_scanner_token)
    try:
        return sitescan.run(body.host, deep=body.deep)
    except BudgetExceeded:  # fixed text; the API treats any non-200 as "try later", never as no proof
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "budget") from None
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))


@app.post("/site-verify")
def site_verify(body: SiteVerifyRequest, x_scanner_token: str | None = Header(default=None)):
    _auth(x_scanner_token)
    try:
        return {"method": sitescan.verify(body.host, body.token)}
    except BudgetExceeded:  # fixed text; the API treats any non-200 as "try later", never as no proof
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "budget") from None
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))


class CodeGuardVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repo: str = Field(max_length=300)
    repo_id: StrictInt | None = Field(default=None, gt=0)  # None on first verification (chat.md #102)
    challenge_digest: str = Field(pattern=r"^[0-9a-f]{64}$")  # SHA-256 of the challenge; never the challenge


class CodeGuardScanRequest(CodeGuardVerifyRequest):
    repo_id: StrictInt = Field(gt=0)  # required: scans only run on a verified, stored identity
    owner_id: StrictInt = Field(gt=0)  # stored by the API at verification
    osv_opt_in: StrictBool = False


@app.post("/codeguard-verify")
def codeguard_verify(body: CodeGuardVerifyRequest, x_scanner_token: str | None = Header(default=None)):
    _auth(x_scanner_token)
    try:
        return codeguard.verify(body.repo, body.repo_id, body.challenge_digest)
    except (BudgetExceeded, codeguard.GitHubBudgetSpent):  # shared limits, not this repository: busy, no state change
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "budget") from None
    except BlockedRequest:  # GitHub unreachable or rate-limited: "try later", never "no proof"
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "unavailable") from None
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))


@app.post("/codeguard-scan")
def codeguard_scan(body: CodeGuardScanRequest, x_scanner_token: str | None = Header(default=None)):
    _auth(x_scanner_token)
    try:
        return codeguard.run(body.repo, body.repo_id, body.owner_id, body.challenge_digest, osv_opt_in=body.osv_opt_in)
    except PermissionError:  # fresh proof failed, or the repository id or owner changed: nothing was read
        raise HTTPException(status.HTTP_403_FORBIDDEN, "not verified") from None
    except codeguard.Busy:  # one analysis at a time; nothing was downloaded
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "busy") from None
    except (BudgetExceeded, codeguard.GitHubBudgetSpent):  # shared limits, not this repository: busy, no state change
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "budget") from None
    except BlockedRequest:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "unavailable") from None
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))


@app.get("/health")
def health():
    return {"status": "ok", "safe_browsing": bool(GSB_KEY)}


ANSWER_WITHIN = 7.0  # below the API's own 8 s limit, so one slow lookup never costs the other answers


def _wait(job, end: float, late):
    """The lookup's answer, or `late` if it isn't ready in time or failed. Never raises."""
    try:
        return job.result(timeout=max(0.0, end - time.monotonic()))
    except Exception as e:  # noqa: BLE001 - one bad address must not hide what the others say
        job.cancel()
        log.warning("lookup skipped: %s", type(e).__name__)
        return late


def _no_age() -> dict:
    return {"created": None, "age_days": None, "registrar": None, "error": "timeout"}


@app.post("/enrich")
def enrich(body: EnrichRequest, x_scanner_token: str | None = Header(default=None)):
    _auth(x_scanner_token)
    start = time.monotonic()
    first, last = start + ANSWER_WITHIN * 0.65, start + ANSWER_WITHIN
    out: dict = {"domains": {}, "short_links": [], "safe_browsing": None}

    domains = sorted({d.lower().strip(".") for d in body.domains if 0 < len(d) <= 253})
    links = [u for u in body.short_links if len(u) <= 2048]
    ages = {d: _pool.submit(intel.domain_age, d) for d in domains}
    expanded = [(u, _pool.submit(intel.expand_short_link, u)) for u in links]
    listed = [_pool.submit(intel.safe_browsing, body.urls, GSB_KEY)] if GSB_KEY and body.urls else []

    for u, job in expanded:
        out["short_links"].append(_wait(job, first, {"url": u, "chain": [], "destination": None, "error": "timeout"}))

    # Second round, for where the short links lead: how old is the site, and is it on the dangerous
    # list? (Lookups about the address only; we still never visit it.)
    found = list(dict.fromkeys(s["destination"] for s in out["short_links"] if s["destination"]))
    more = {intel.registrable(u) for u in found} - {""} - set(domains)
    ages |= {d: _pool.submit(intel.domain_age, d) for d in sorted(d for d in more if not intel.is_official(d))[:10]}
    if GSB_KEY and found:
        listed.append(_pool.submit(intel.safe_browsing, found, GSB_KEY))

    for d, job in ages.items():
        out["domains"][d] = _wait(job, last, _no_age())
    answers = [a for a in (_wait(job, last, None) for job in listed) if a is not None]
    if answers or (GSB_KEY and not listed):
        out["safe_browsing"] = {url: threats for a in answers for url, threats in a.items()}
    return out
