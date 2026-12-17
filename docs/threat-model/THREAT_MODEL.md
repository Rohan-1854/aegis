# Aegis threat model (v0.1, Phase 0–1)

Method: STRIDE per component. Revisit at the start of every phase.
Next step: draw the data-flow diagram in OWASP Threat Dragon and store the JSON in this folder.

## Assets
- User accounts and sessions
- Passkey public keys and sign counters
- Audit log (must stay trustworthy)
- Messages users paste into Scam Check (sensitive, may contain personal data)
- Later: vault ciphertext, domain scan results, GitHub tokens, LLM proxy traffic

## Trust boundaries
1. Browser ↔ Next.js (public internet)
2. Next.js ↔ FastAPI (internal network)
3. FastAPI ↔ database
4. (Phase 1 follow-up) Scanner workers ↔ the internet: **untrusted, sandboxed**

## Threats and controls

| STRIDE | Threat | Control (status) |
|---|---|---|
| Spoofing | Password phishing / credential stuffing | Passkeys only, no passwords; origin-bound by WebAuthn (done) |
| Spoofing | Replay of a WebAuthn response | Single-use 5-minute challenges, deleted on first use (done, tested) |
| Spoofing | Cloned authenticator | Sign-count check by py_webauthn (done) |
| Spoofing | Account enumeration | Usernameless login; identical errors for unknown or bad credentials (done) |
| Tampering | CSRF | SameSite=Strict cookie and Origin allow-list on all state-changing requests (done, tested) |
| Tampering | Audit history edited | Hash-chained rows, `verify_chain()` (done, tested); Postgres REVOKE UPDATE/DELETE (infra/postgres) |
| Repudiation | "I didn't log in from there" | Audit log of logins, logouts, session revocation with IP and device, visible to the user (done) |
| Info disclosure | Session token theft from DB | Only SHA-256 of the token stored (done) |
| Info disclosure | XSS steals session | httpOnly cookie, CSP, React escaping, links in results never rendered clickable (done; nonce-CSP TODO) |
| Info disclosure | Pasted messages leak | Not stored, not logged; only verdict and score logged for signed-in users (done) |
| Info disclosure | Cross-tenant reads | Every query scoped by user_id; Postgres RLS policies (SQL ready, apply with migrations) |
| DoS | Scan or auth flooding | Per-IP rate limits (in-memory now → Redis), 100 KB input cap (done) |
| DoS | ReDoS in scam rules | Bounded regexes, input cap; TODO: fuzz the engine |
| Elevation | SSRF via scanned URLs | Phase 1 engine never fetches URLs. Phase 1 follow-up workers: isolated network, block private/link-local/metadata IPs, re-resolve after every redirect |
| Elevation | Container breakout | Non-root, read-only FS, cap_drop ALL, no-new-privileges (compose, done) |
| Supply chain | Malicious dependency or action | pip-audit, npm audit, Trivy, gitleaks, Semgrep in CI (done); TODO: pin actions to SHAs, SBOM and Sigstore |

## Accepted risks / TODO before public launch
- Rate limiter is per-process memory → move to Redis.
- CSP still allows `'unsafe-inline'` scripts → nonce-based CSP.
- Dev uses SQLite and `create_all`; production needs Postgres and Alembic migrations.
- Account recovery is not built yet (lose every passkey = lose the account). Plan: recovery codes and a second passkey nudge (nudge done).
