"""Aegis scanner worker.

An isolated service that does the risky part of Scam Check: talking to the
internet. It has no database, no user data and no session secrets. In Docker it
is the only container with internet egress, and it can't reach db/redis.

Run locally:  uvicorn scanner.main:app --port 8100
"""
from __future__ import annotations

import hmac
import os
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from scanner import codeguard, intel, sitescan
from scanner.netguard import BlockedRequest, BudgetExceeded

ENV = os.getenv("AEGIS_ENV", "development")
TOKEN = os.getenv("AEGIS_SCANNER_TOKEN") or ("dev-only-scanner-token" if ENV == "development" else "")
GSB_KEY = os.getenv("AEGIS_GSB_API_KEY", "")

app = FastAPI(title="Aegis scanner", docs_url=None, redoc_url=None, openapi_url=None)
_pool = ThreadPoolExecutor(max_workers=16)


class EnrichRequest(BaseModel):
    # Bounded inputs: the worker can't be turned into a bulk-lookup service.
    domains: list[str] = Field(default_factory=list, max_length=10)
    short_links: list[str] = Field(default_factory=list, max_length=10)
    urls: list[str] = Field(default_factory=list, max_length=20)


def _auth(token: str | None) -> None:
    # Fail closed: without a configured token nobody may call the worker.
    if not TOKEN or not token or not hmac.compare_digest(token, TOKEN):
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


@app.post("/enrich")
def enrich(body: EnrichRequest, x_scanner_token: str | None = Header(default=None)):
    _auth(x_scanner_token)
    domains = sorted({d.lower().strip(".") for d in body.domains if 0 < len(d) <= 253})
    age_f = {d: _pool.submit(intel.domain_age, d) for d in domains}
    exp_f = [_pool.submit(intel.expand_short_link, u) for u in body.short_links if len(u) <= 2048]

    out: dict = {"domains": {}, "short_links": [], "safe_browsing": None}
    for d, f in age_f.items():
        out["domains"][d] = f.result(timeout=10)
    for f in exp_f:
        out["short_links"].append(f.result(timeout=10))

    # Second round: how old is the site each short link leads to? (RDAP only; we still never visit it)
    dest_domains = {intel.registrable(s["destination"]) for s in out["short_links"] if s["destination"]}
    dest_domains = {d for d in dest_domains if d and d not in out["domains"] and not intel.is_official(d)}
    for d, f in {d: _pool.submit(intel.domain_age, d) for d in sorted(dest_domains)[:10]}.items():
        out["domains"][d] = f.result(timeout=10)

    if GSB_KEY:
        targets = list(dict.fromkeys(body.urls + [s["destination"] for s in out["short_links"] if s["destination"]]))
        try:
            out["safe_browsing"] = intel.safe_browsing(targets[:50], GSB_KEY) if targets else {}
        except BlockedRequest:
            out["safe_browsing"] = None
    return out
