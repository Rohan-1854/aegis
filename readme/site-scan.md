# Site Scan

A security report card for your website (A–F, score out of 100) with a fix for every problem.

**What it checks:** secure connection (certificate, expiry, old TLS, http→https), browser
protections (HSTS, CSP, clickjacking, MIME sniffing, Referrer-Policy, cookie flags, version leaks),
email spoofing (SPF, DMARC, DKIM), domain settings (CAA), security.txt, and, for verified
owners, exposed files such as `.git`, `.env` and database backups.

**Verifying ownership:** add the TXT record or upload the small text file shown on the page,
then press Check. Until then, scans only make the requests a normal visitor would, and the
old-TLS test shows "not tested". Ownership is re-checked before every full scan; if it fails
twice in a row, the site goes back to unverified and you get an alert.

**Limits:** 10 websites per account; one scan per site every 2 minutes; the last 20 scans kept.
Internal addresses (IPs, `.local`, `.lan`) are refused.

Design details: [docs/design/SITESCAN.md](../docs/design/SITESCAN.md).
