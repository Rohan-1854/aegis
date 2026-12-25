# Aegis

One security app for families and small businesses: Scam Check, an encrypted Vault, Site Scan,
Alerts, Code Guard, AI Guard and Home Net. See [release readiness](docs/RELEASE-READINESS.md)
for the checks still open before a public release.

## Status

| Phase | Module | State |
|---|---|---|
| 0 | Foundation: passkey login, sessions, audit log, security headers, CI security pipeline, threat model | **Done** |
| 1 | Scam Check: messages, links, raw emails, QR codes (incl. UPI pay QRs), online checks (domain age, short-link expansion, optional Google Safe Browsing) | **Done** |
| 2 | Vault (zero-knowledge): recovery key, passkey unlock, encrypted items, files and ID scans, family vaults, emergency access, breach check, vault health → Security Score ([design](docs/design/VAULT.md)) | **Done** |
| 3 | Site Scan: TLS, headers, email spoofing (SPF/DMARC/DKIM), CAA, exposed files for verified owners; feeds the Security Score ([design](docs/design/SITESCAN.md)) | **Done** |
| 4 | Alerts: in-app bell, browser/phone push, email and Telegram; new-device sign-ins, emergency access, breached passwords, website regressions; weekly site rescans ([design](docs/design/ALERTS.md)) | **Done** |
| 5 | Code Guard: security check-up for a public GitHub repository you prove you control (leaked-secret indicators, vulnerable dependencies via optional OSV.dev, GitHub Actions risks, housekeeping) ([guide](readme/code-guard.md)) | **Done** (PR #41, #45) |
| 6 | [AI Guard](docs/design/AIGUARD.md) | Built (PR #66); checked in Chrome, Edge, Brave and Firefox; Safari and phones untested |
| 7 | [Home Net](readme/home-net.md) | Merged in PR #69; checked in Chrome, Edge, Brave and Firefox; Safari and phones untested |
| 8 | Hardening | [Implemented controls and open release checks](docs/threat-model/THREAT_MODEL.md) |

More: [readme/](readme/README.md) has a guide per module and the [changelog](readme/CHANGELOG.md).

## Run locally (Windows)

Three terminals:

```powershell
# 1. API  (http://127.0.0.1:8000, docs at /docs)
cd backend
py -3.14 -m venv .venv          # first time only
.venv\Scripts\pip install --require-hashes -r requirements.txt -r requirements-dev.txt
.venv\Scripts\python -m uvicorn app.main:app --reload --port 8000

# 2. Scanner worker (online checks; optional, Scam Check works offline without it)
cd backend
.venv\Scripts\python -m uvicorn scanner.main:app --port 8100   # restart after scanner changes

# 3. Web  (http://localhost:3000)
cd apps\web
npm install                      # first time only
npm run dev
```

Optional alert settings (in `backend/.env`): `AEGIS_SMTP_HOST`, `AEGIS_SMTP_USER`, `AEGIS_SMTP_PASSWORD`, `AEGIS_SMTP_FROM`;
`AEGIS_TELEGRAM_BOT_TOKEN`, `AEGIS_TELEGRAM_BOT_USERNAME`. Without SMTP, dev emails land in `backend/outbox/`.

Open **http://localhost:3000**. Use `localhost`, not `127.0.0.1`, or passkeys won't work
(the WebAuthn relying party ID is `localhost`).

Tests: `cd backend; .venv\Scripts\python -m pytest -q` and `cd apps\web; npm test`

The passkey and recovery journey in real Chrome: `bash infra/e2e/ci.sh` after `npm run build` (set `PYTHON` to
the backend's Python). It starts its own throwaway servers on ports 3000 and 8000.

Vault end-to-end test against the running stack (dev DB only):
`python backend\scripts\e2e_session.py <token-file>`, then set `E2E_BASE_URL=http://localhost:3000` and `E2E_SESSION` from that file and run `npm test` in apps\web.

Full stack in Docker (Postgres + Redis): copy `infra/.env.example` to `infra/.env`, fill it, generate
local role-password files with `python infra/postgres/create_secrets.py`, then run
`docker compose -f infra/docker-compose.yml up --build`. Optional SMTP, Telegram and VAPID
credentials belong in the corresponding files under `infra/secrets/`; the VAPID public key goes in
`infra/.env`. Keep those files and `infra/.env` private and untracked. Role provisioning runs on
each Compose startup, including when the Postgres data volume already exists.

### Passkeys

Keep at least two. **Dashboard → Your passkeys → Add a passkey** asks you to confirm with one you
already have, then creates the new one. **Remove** asks you to confirm with a different passkey, so
the last one can't be removed. Removing a passkey signs out your other devices and stops it opening
the Vault. Both send an alert. Migration 0014 adds the database rules for this.

### Account recovery

While signed in, open **Dashboard → Your passkeys → Account recovery code** and confirm with a passkey.
The API queues a change notice to your verified channels. Save the single-use code
offline. Anyone with the code can take over your account. Creating another code cancels the old one
and invalidates any open recovery attempt.

Provision `aegis_recovery_owner` with `infra/postgres/bootstrap.sql` before migration 0012.
If you lose all passkeys, choose **Lost every passkey?** at sign-in. Enter the account code and
register a new passkey. If you cancel, wait ten minutes for the reservation to expire before retrying.
Success revokes prior sessions, retires old sign-in credentials and shows a replacement code once.
Delivery of the recovery alert depends on previously verified channels and provider availability.
There is no cancellation period.

Account recovery cannot decrypt the Vault. Use your separate Vault recovery key and re-enable
passkey unlock with the new passkey. If you lost every Vault unlock method, its contents remain inaccessible.

### Email verification budget

New Compose setups generate an API-only `infra/secrets/email_quota_key` alongside the database credentials.
For existing installations create that file before upgrading, using 32 random bytes encoded as 64 hex
characters. Keep it private, readable by the container and consistent across API instances. Standalone
APIs use `AEGIS_EMAIL_QUOTA_KEY_FILE`. Missing or malformed keys block verification requests.
The deployment owner can change `email_budget_policy.hourly_limit` on row 1 (default 100)
in a migration transaction with `SET LOCAL ROLE aegis_owner`. API and worker roles have no table access.
Initial sends and resends share this rolling global limit. Worker retries reuse their charge.

Drain old API writers before migration 0009 and restart with the new API. The old SQL signature is removed.
New rows store only the HMAC of the normalized destination. Keep legacy matching until the worker has
purged all pre-upgrade rows after 24 hours.

For rotation, drain old writers and mount the old file read-only on the API alone. Set
`AEGIS_EMAIL_QUOTA_PREVIOUS_KEY_FILE` to that mount path using a Compose override. Start all API
replicas with the new current key and the previous key together. Keep both until the next deployment
or 24 hours after the last old writer stopped, whichever is later. Only the current key writes new
rows. Both digests count toward the destination limit. Duplicate or malformed keys prevent startup.
If either configured file becomes unreadable, issuance returns 503. Do not overlap two rotations.

### Telegram confirmation

Before upgrading existing Compose setups, create a separate private file
`infra/secrets/telegram_binding_key` containing 32 random bytes encoded as 64 hex characters.
New installations generate it with the other credentials. Only the API and worker share this key
via `AEGIS_TELEGRAM_BINDING_KEY_FILE`. Deploy migration 0010, API, worker and notifier together.
Previously issued links must be replaced. Open the new link in a private chat and enter the
eight-digit code in Alerts within ten minutes. Five incorrect entries invalidate the challenge.

### External alert budget and operator report

Migration 0011 sets a rolling limit of 60 external copies per account per hour. Change the positive
`hourly_limit` on row 1 of `alert_budget_policy` using the migration role with `SET LOCAL ROLE aegis_owner`
in a transaction. Retries reuse the existing row. Suppressed copies appear as counts in the inbox.
Only the account recovery event bypasses this limit.

From `backend`, run `python -m tools.alert_deadletters` with the same migration connection settings
as Alembic. With an upgraded Compose stack, run
`docker compose -f infra/docker-compose.yml run --rm --no-deps migrate python -m tools.alert_deadletters`.
The CSV groups retained terminal failures by UTC day, channel and failure category.
It excludes failures before this migration with unknown completion dates. Deleting a channel removes
its outbox history, so the report is a snapshot of retained failures.

### Rate limits

Signed-in POST, PUT, PATCH and DELETE requests with no route-specific limit share a budget
of 120 writes per account per 60 seconds by default. Configure `AEGIS_RATE_LIMIT_WRITE`
and `AEGIS_RATE_LIMIT_WINDOW_SECONDS` on the API. Exhaustion returns 429. Limiter errors
return 503. Signing out, revoking other sessions, denying emergency access and revoking an
emergency grant remain available. See [the route inventory](docs/security/ROUTES.md).

The local API uses an in-memory window only in development without a Redis host.
For shared limits set `AEGIS_REDIS_HOST`, `AEGIS_REDIS_PORT` (default 6379) and
`AEGIS_REDIS_PASSWORD` on the API. Compose supplies these and creates the restricted
`limiter` user on a dedicated internal Redis service. Use a high-entropy password.
Rotating it changes the hashed bucket names and starts new windows.

The API container ignores forwarded headers by default. In the local Compose stack
requests through the web proxy therefore share its network bucket. Before public
deployment, configure a trusted ingress that replaces incoming forwarding headers
with the real peer address and trust only that ingress in Uvicorn. Never trust all peers.

A reference ingress does exactly this: nginx terminates TLS on `127.0.0.1:443`, sends `/api/*`
to the API and everything else to web, and the API trusts forwarded headers only from nginx's
fixed address (design: `docs/design/INGRESS.md`). Make a certificate for `localhost` first, then
start it with the override file:

    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost" -keyout infra/secrets/ingress.key -out infra/secrets/ingress.crt
    docker compose -f infra/docker-compose.yml -f infra/docker-compose.ingress.yml up --build

The site is then at `https://localhost` (your browser will warn about the self-made certificate).
CI starts the same stack and checks it (`infra/ingress/ci.sh`).

Protected routes return 429 with `Retry-After` when the window is full and 503
if Redis is unavailable. Reading Vault keys still requires authentication during
an outage. Routes without a limiter stay available. Redis uses a 96 MiB limit
with no eviction and append-only persistence. Monitor memory and persistence
errors. Loss of the Redis volume resets the counters.

## Layout

```
backend/app/core/            config, DB models, security middleware, sessions, rate limiting
backend/app/modules/auth/    passkey (WebAuthn) registration and login
backend/app/modules/audit/   hash-chained, append-only audit log
backend/app/modules/scamcheck/  scam detection engine and API
backend/app/modules/vault/   zero-knowledge vault API: items, files, families, emergency access, health, score
backend/app/modules/sitescan/  Site Scan API (sites, ownership verification, scan history)
backend/app/modules/alerts/  alert rules, outbox, email/Telegram/Web Push worker client
backend/app/modules/codeguard/  Code Guard client for the scanner (bounded, exact-schema answers)
backend/notifier/             isolated provider egress for SMTP, Telegram and Web Push
backend/scanner/             isolated worker for all outbound requests (SSRF-hardened HTTP, RDAP, short links, HIBP, Site Scan, Code Guard)
apps/web/                    Next.js frontend (proxies /api to the backend)
infra/                       docker-compose, Postgres hardening SQL
docs/threat-model/           STRIDE threat model
docs/security/ROUTES.md      generated security map of every API endpoint
docs/design/                 design docs (Vault, Site Scan, Alerts, Code Guard, image signing)
readme/                      module guides and changelog
.github/workflows/           tests + gitleaks, Semgrep, Trivy, pip-audit, npm audit
```

## Security design highlights

- **No passwords.** Passkeys only, user verification required, single-use challenges.
- **Server-side sessions.** The cookie is httpOnly, SameSite=Strict, and stores a random token. The DB keeps only its hash, so sessions can be revoked ("Sign out other devices").
- **CSRF.** Origin allow-list on every state-changing request.
- **Tamper-evident audit log.** Each row hashes the previous one.
- **Scam Check privacy.** Messages are analysed in memory and never stored. QR images are decoded in the browser and never uploaded.
- **Isolated egress.** The scanner and notifier are separate processes with distinct network access. The scanner has no DB access; each request is checked for safe IPs and ports and pinned to the checked IP, with every redirect re-checked. It never visits the scam site itself: short links are followed only while they stay on shortener services. The notifier has no DB or Redis credentials and sends only fixed alert templates to its configured providers.
- **Authenticated scanner channel.** The API and worker reach the scanner only over TLS that trusts our own internal
  certificate authority, checks the scanner's name and follows no redirects; outside development a plain-HTTP or
  unpinned setup refuses to connect. `cd backend && python -m tools.make_scanner_tls ../infra/secrets` makes the
  scanner and notifier certificates (the CA's private key is discarded after signing).

See [docs/threat-model/THREAT_MODEL.md](docs/threat-model/THREAT_MODEL.md).
