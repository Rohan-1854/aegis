# Changelog

Newest first. Each entry matches a commit on GitHub.

## Phase 5: Code Guard (`ca0fbd5`)
- Security check-up for public GitHub repositories, with an A–F grade and a fix for every problem.
- Finds leaked secrets (shown partly hidden), dependencies with known vulnerabilities (OSV.dev: npm,
  Python, Go, Rust), unsafe GitHub Actions workflows, committed .env files and missing security policy/updates.
- Weekly automatic rechecks; alerts when a secret or other high-risk problem appears; counts toward the Security Score.

## Phase 4: Alerts (`1616861`)
- Bell in the menu with an unread count, and an Alerts page.
- Alerts by browser/phone notification (Web Push), email (verified by code) and Telegram (one-time link);
  choose "urgent only", "important and urgent" or "everything" per destination.
- Alerts for new-device sign-ins, emergency access (requested, released, opened), blocked invites,
  family changes, newly breached passwords, and websites that get worse (exposed file, new problem, grade drop).
- Websites are rescanned automatically every week.

## Phase 3: Site Scan (`12e081a`)
- Website report card with A–F grade, score and a "How to fix" for every problem.
- Checks: certificate, expiry, TLS version, http→https redirect, HSTS, CSP, nosniff,
  clickjacking, Referrer-Policy, server version leaks, cookie flags, SPF, DMARC, DKIM, CAA, security.txt.
- Exposed-file check (.git, .env, backups, status pages) only after ownership is verified by DNS or file.
- Website security now counts toward the Security Score.

## Phase 2f: Emergency access, breach check, vault health (`77e73da`)
- Trusted contacts can request read-only access to your personal vault after a 1–7 day wait you can deny.
- Breached-password check via Have I Been Pwned without revealing passwords (k-anonymity).
- Vault health (weak, reused, breached, expiring) and the first real Security Score on the dashboard.

## Phase 2e: Family vaults (`f76f8ad`)
- Shared vaults for up to 10 people with tamper-proof invite links; full re-key when someone leaves or is removed.

## Phase 2d: Encrypted files and ID documents (`066f2d8`)
- Attach files (up to 25 MB, 1 GB per family), encrypted in the browser in chunks; ID document item type.

## Phase 2b: Passkey unlock (`0950b51`)
- Unlock the vault with your fingerprint or face (passkey PRF); strict nonce-based Content-Security-Policy.

## Phase 2a/2c: Vault core (`e2e3f78`, design `68821f6`)
- Zero-knowledge encryption, mandatory recovery key (Emergency Kit), encrypted logins, notes, cards and emergency info, password generator, auto-lock.

## Phase 1: Scam Check (`c7ed999`)
- QR code scanning including UPI pay QRs; online checks (domain age, short-link expansion, optional Google Safe Browsing) through an isolated scanner.

## Phase 0: Foundation (`4252c21`)
- Passkey login, sessions, hash-chained audit log, security headers, CI security pipeline, threat model; first Scam Check engine.
