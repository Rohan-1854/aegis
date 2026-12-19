# Site Scan (Phase 3)

A security report card for a website, written for owners who aren't security experts.
Every finding has a plain-language explanation and a concrete fix.

## Checks

| Category | Checks |
|---|---|
| Secure connection | Valid certificate, days to expiry, TLS version, TLS 1.0/1.1 still accepted, http:// → https:// redirect |
| Browser protections | HSTS, Content-Security-Policy (inline scripts flagged), nosniff, clickjacking (XFO / frame-ancestors), Referrer-Policy, server version leaks, cookie flags (Secure, HttpOnly, SameSite) |
| Email spoofing | SPF (missing, duplicate, `+all`), DMARC (missing, `p=none`), DKIM under common selectors |
| Domain settings | CAA |
| Exposed files | `.git`, `.env`, `.DS_Store`, config backups, SQL dumps, server-status, phpinfo (**verified owners only**); security.txt |

Score: each check has a weight (high 10, medium 5, low 2). A warning earns half and "info"
doesn't count. Broken HTTPS caps the score at 40. Grades: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, else F.

## Safety and ethics

- **Passive by default.** For a site you haven't verified, we make only the requests a normal
  visitor's browser makes, plus public DNS lookups. Exactly:
  - one TLS handshake to port 443 (certificate, version, expiry), the way a browser connects;
  - `GET http://<host>/` and `GET https://<host>/`, each following up to 5 redirects;
  - `GET https://<host>/.well-known/security.txt` (RFC 9116), following up to 2 redirects;
  - DNS lookups (SPF, DMARC, DKIM under common selectors, CAA) over DNS-over-HTTPS to Cloudflare.
- **Owner-only checks** (after proof of ownership, below): the exposed-file probes, and a
  handshake that offers *only* TLS 1.0/1.1. No modern browser does that (RFC 8996 forbids these
  versions), so unverified sites show this check as "not tested" with no effect on the score.
- **Fresh proof before every deep scan**, including the weekly rescan. A stored "verified" flag
  goes stale when a domain changes hands. The first failed re-check runs that scan passively;
  two failures in a row clear the verification and send a generic alert ("couldn't confirm you
  still own one of your websites"). A success resets the count. Each scan records its coverage
  (`passive` or `deep`), and regression alerts compare only scans with the same coverage.
  Only an exact `dns` or `file` answer counts as proof. If the check can't run (scanner down or a
  malformed reply), that scan is passive and the event is audited as `site.verify_unavailable`,
  but the failure count is not touched, so our own outage never removes a verification.
  The counter is updated atomically, so a manual scan and the weekly rescan can't lose a failure.
  The scanner's result must echo the requested mode (`deep` and `coverage`) or it is rejected.
- **Proof of ownership.** You prove it with a TXT record at
  `_aegis-verify.<host>` or a file at `/.well-known/aegis-verify.txt`, holding a random
  per-site token. Probes are single GETs with no redirects, capped at 32 KB, and the content
  is matched against format signatures (so soft-404 pages don't count). **Contents are never
  stored or returned.**
- **All network access runs in the isolated scanner** through netguard: public IPs only,
  pinned connections, ports 80/443, and size and time limits. Internal hostnames
  (`.local`, `.lan`, IP literals) are refused before anything is sent.
- **Rate limits:** at most 10 sites per user, one scan per site every 2 minutes, plus the
  per-user scan rate limit. The last 20 scans per site are kept.
- **DNS** goes over DNS-over-HTTPS (Cloudflare), through the same safe request path.

## Security Score

When a user has scanned sites, the average of each site's latest score adds a "Website
security" part (40 points). The total is normalised back to 100.

## Later

- Scheduled weekly rescans and alerts on grade drops (with the Alerts module, Phase 4).
- Certificate Transparency watch for look-alike domains.

## Scanner result contract
The API treats the scanner as untrusted (it parses the internet). `backend/app/modules/sitescan/schema.py`
accepts a result only if it matches exactly:
- top-level fields `host, domain, deep, coverage, score, grade, scanned_at, categories, checks`, nothing else;
  host and mode must match the request;
- every check has a known id with its fixed category (exposure ids only for the fixed probe paths), a known
  status and severity, and bounded text (title ≤ 200, detail ≤ 1000, fix ≤ 300 characters);
- strict types (no `true` for a number), score 0–100, grade derived from the score, 1–64 unique checks;
- passive results carry no owner-only findings;
- every result contains the always-run checks (HTTPS, SPF, DMARC, CAA, security.txt); deep results contain the
  exposed-file result; passive results with working HTTPS say the legacy TLS test was skipped;
- the score is recomputed from the checks and must match; the timestamp must carry a time zone.

These are consistency checks only: they can't prove a compromised scanner told the truth.

Before any of that, the reply itself is bounded: at most 256 KB read (error replies too), no compressed
replies, valid JSON object only. Scanner error text reaches the user only if it is one of our own fixed
messages; otherwise a generic one is shown.

Anything else is refused with "unexpected result" and nothing is stored. Tests keep the contract in sync
with the scanner source (`tests/test_sitescan_schema.py`).

## Connection budget (protects scanned sites)
Every outbound connection the scanner makes is charged before DNS or connecting
(`scanner/netguard.py` `ConnectionBudget`, called from `resolve_public`):
- per destination host, 60 attempts per minute, whoever caused them (scans, proofs, redirect hops, probes);
- 600 destination attempts per minute in total;
- our own DNS-over-HTTPS lookups draw on a separate allowance of 1,200 per minute. Only `doh()`'s first hop to
  the configured resolver qualifies; the same host reached as a scan target or redirect gets ordinary limits;
- an overall ceiling of 1,800 attempts per minute covers everything, resolver lookups included;
- at most 10,000 tracked hosts; live budgets are never evicted, and a new host is refused when the table is full.

The values are starting policy, to be checked against local measurements before public release.

When a budget is spent, the scan fails as a whole (scanner answers 429). Nothing is stored, compared or alerted;
the last completed report stays as it was. Users see "This website was scanned recently. Try again later.";
a scheduled rescan is deferred and recorded as `site.scan_deferred` in the activity log. A proof check blocked by
the budget is "unavailable", so it never authorises deep work and never counts toward ownership loss.

The budget is in memory because the scanner runs as one process. Running several scanner replicas first needs a
shared, isolated coordinator (not access to the data network). The API-side per-host budget (layer A) follows
once the shared Redis limiter (PR #8) lands.
