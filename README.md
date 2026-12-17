# Aegis

One security app for families and small businesses: Scam Check, an encrypted Vault, Site Scan,
Alerts, Code Guard, AI Guard and Home Net, all behind a single passkey login and one security score.

## Status

| Phase | Module | State |
|---|---|---|
| 0 | Foundation: passkey login, sessions, audit log, security headers, CI security pipeline, threat model | **Done** |
| 1 | Scam Check: messages, links, raw emails | **Done** (offline engine) · next: reputation lookups, QR codes |
| 2 | Vault (zero-knowledge) | Next |
| 3–8 | Site Scan, Alerts, Code Guard, AI Guard, Home Net, hardening | Planned |

## Run locally (Windows)

Two terminals:

```powershell
# 1. API  (http://127.0.0.1:8000, docs at /docs)
cd backend
py -3.14 -m venv .venv          # first time only
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m uvicorn app.main:app --reload --port 8000

# 2. Web  (http://localhost:3000)
cd apps\web
npm install                      # first time only
npm run dev
```

Open **http://localhost:3000**. Use `localhost`, not `127.0.0.1`, or passkeys won't work
(the WebAuthn relying party ID is `localhost`).

Tests: `cd backend; .venv\Scripts\python -m pytest -q`

Full stack in Docker (Postgres + Redis): copy `infra/.env.example` to `infra/.env`, fill it, then
`docker compose -f infra/docker-compose.yml up --build`.

## Layout

```
backend/app/core/            config, DB models, security middleware, sessions, rate limiting
backend/app/modules/auth/    passkey (WebAuthn) registration and login
backend/app/modules/audit/   hash-chained, append-only audit log
backend/app/modules/scamcheck/  scam detection engine and API
apps/web/                    Next.js frontend (proxies /api to the backend)
infra/                       docker-compose, Postgres hardening SQL
docs/threat-model/           STRIDE threat model
.github/workflows/           tests + gitleaks, Semgrep, Trivy, pip-audit, npm audit
```

## Security design highlights

- **No passwords.** Passkeys only, user verification required, single-use challenges.
- **Server-side sessions.** The cookie is httpOnly, SameSite=Strict, and stores a random token. The DB keeps only its hash, so sessions can be revoked ("Sign out other devices").
- **CSRF.** Origin allow-list on every state-changing request.
- **Tamper-evident audit log.** Each row hashes the previous one.
- **Scam Check privacy.** Messages are analysed in memory and never stored. URLs are never fetched (no SSRF).

See [docs/threat-model/THREAT_MODEL.md](docs/threat-model/THREAT_MODEL.md).
