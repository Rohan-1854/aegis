"""Strict contract for what the scanner may return (threat model: compromised scanner).

Anything outside this shape is refused before it is stored or shown: unknown fields,
unknown check ids or categories, wrong types (no bool-for-int coercion) and oversized
text. Site-controlled text (header values, CAA records, certificate issuer) only ever
appears inside `detail`, which is bounded here and truncated at the source.
"""
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

CATEGORIES = {
    "https": "Secure connection (HTTPS)",
    "headers": "Browser protections",
    "email": "Email spoofing protection",
    "dns": "Domain settings",
    "exposure": "Exposed files",
}
# Category of every check id the scanner can emit.
CHECK_IDS = {
    "https": "https", "cert_expiry": "https", "tls_version": "https", "legacy_tls": "https",
    "http_redirect": "https",
    "hsts": "headers", "csp": "headers", "framing": "headers", "nosniff": "headers", "referrer": "headers",
    "version_leak": "headers", "cookies": "headers",
    "spf": "email", "dmarc": "email", "dkim": "email",
    "caa": "dns",
    "security_txt": "exposure", "exposed": "exposure",
}
EXPOSED_PATHS = ("/.git/HEAD", "/.env", "/.DS_Store", "/wp-config.php.bak", "/backup.sql",
                 "/server-status", "/phpinfo.php")
OWNER_ONLY = {"exposed", *(f"exposed:{p}" for p in EXPOSED_PATHS)}
MAX_CHECKS = 64


def grade_for(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"


Text = Annotated[str, StringConstraints(min_length=1, max_length=200)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class CheckResult(_Strict):
    id: Annotated[str, StringConstraints(max_length=64)]
    category: Literal["https", "headers", "email", "dns", "exposure"]
    status: Literal["pass", "warn", "fail", "info"]
    severity: Literal["high", "medium", "low"]
    title: Text
    detail: Annotated[str, StringConstraints(max_length=1000)]
    fix: Annotated[str, StringConstraints(max_length=300)] | None = None

    @model_validator(mode="after")
    def _known(self):
        if self.id.startswith("exposed:"):
            if self.id not in OWNER_ONLY or self.category != "exposure":
                raise ValueError("unknown exposure check")
        elif CHECK_IDS.get(self.id) != self.category:
            raise ValueError("unknown check id or wrong category")
        return self


class ScanResult(_Strict):
    host: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    domain: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    deep: bool
    coverage: Literal["deep", "passive"]
    score: Annotated[int, Field(ge=0, le=100)]
    grade: Literal["A", "B", "C", "D", "F"]
    scanned_at: Annotated[str, StringConstraints(min_length=20, max_length=40)]
    categories: dict[str, str]
    checks: Annotated[list[CheckResult], Field(min_length=1, max_length=MAX_CHECKS)]

    @model_validator(mode="after")
    def _consistent(self):
        if self.coverage != ("deep" if self.deep else "passive"):
            raise ValueError("coverage does not match mode")
        if self.categories != CATEGORIES:
            raise ValueError("unexpected categories")
        if self.grade != grade_for(self.score):
            raise ValueError("grade does not match score")
        ids = [c.id for c in self.checks]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate check id")
        if not self.deep:
            for c in self.checks:
                if c.id in OWNER_ONLY or (c.id == "legacy_tls" and c.status != "info"):
                    raise ValueError("owner-only finding in a passive result")
        return self


def parse(raw: object, host: str, deep: bool) -> ScanResult | None:
    """The validated result, or None when the scanner's reply breaks the contract."""
    try:
        result = ScanResult.model_validate(raw)
    except ValueError:
        return None
    if result.host != host or result.deep is not deep:
        return None
    return result
