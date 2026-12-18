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
  visitor's browser makes, plus public DNS lookups.
- **Active probing needs proof of ownership.** You prove it with a TXT record at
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
