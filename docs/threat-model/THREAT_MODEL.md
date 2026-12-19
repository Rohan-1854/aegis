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
4. Scanner worker ↔ the internet: **untrusted, sandboxed**
5. API ↔ scanner worker (token-authenticated, internal network only)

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
| Info disclosure | XSS steals session or vault keys | httpOnly cookie; strict per-request nonce CSP with 'strict-dynamic', no 'unsafe-inline' scripts, base-uri 'none' (done, verified in browser: injected inline handlers and javascript: URLs blocked); React escaping; vault keys non-extractable |
| Info disclosure | Pasted messages leak | Not stored, not logged; only verdict and score logged for signed-in users (done) |
| Info disclosure | Cross-tenant reads | Every query scoped by user_id; Postgres RLS policies (SQL ready, apply with migrations) |
| DoS | Scan or auth flooding | Per-IP rate limits (in-memory now → Redis), 100 KB input cap (done) |
| DoS | ReDoS in scam rules | Bounded regexes, 100 KB input cap; ReDoS regression harness (`backend/tests/test_redos.py`) runs every engine path on pumped synthetic inputs at the cap in a child process with a parent-enforced deadline. It found and fixed a quadratic HTML tag-strip regex (8.0 s → linear) and a brands × labels loop (1.0 s → 0.2 s) (on branch `test/redos-harness`). Not yet covered: scanner-side regexes on remote responses, Code Guard (Topic 4) |
| Elevation | SSRF via scanned URLs | API never fetches. Scanner worker: http/https on 80/443 only, no URL credentials, all resolved IPs must be public (incl. CGNAT, NAT64, IPv4-mapped), connection pinned to the vetted IP (anti DNS-rebinding), every redirect re-validated, size/time caps (done, tested incl. redirect to 169.254.169.254) |
| Elevation | Compromised scanner reaches data | Separate process/container, no DB or secrets except its own token; compose networks: scanner can reach the internet but not db/redis, and data containers have no internet (done) |
| Spoofing | Anyone calls the scanner | Shared token, constant-time compare, fails closed when unset (done, tested) |
| Info disclosure | Scanning "clicks" a personalised phishing link and confirms the victim | Short links are followed only while they stay on shortener domains; the destination is never requested (done, tested) |
| Info disclosure | QR images leak personal data | Decoded in the browser; only the decoded text is sent (done) |
| DoS | Worker used as bulk lookup service | Per-request caps (10 domains, 10 links, 20 URLs), RDAP cache 24h (done) |
| Elevation | Container breakout | Non-root, read-only FS, cap_drop ALL, no-new-privileges (compose, done) |
| Info disclosure | Passkey PRF secret leaks to the server | Removed from WebAuthn extension results before any request; kept in memory only, single-use, wiped after use or 2 min (done, unit-tested) |
| Spoofing | Attacker attaches their own passkey to a victim's vault | Server only accepts credential ids registered to the signed-in user; wrapping needs the User Key, which needs the recovery key (done, tested) |
| Tampering | Server reorders, truncates or swaps file chunks | Per-chunk AAD (vault, file, index, is-last); per-file key bound to vault+item; size re-checked after decrypt (done, tested) |
| Elevation | Malicious uploaded file (HTML/SVG) runs script when opened | Decrypted downloads forced to octet-stream; inline preview only for raster images; chunks served as attachment, no-store (done) |
| DoS | Storage exhaustion | 25 MB per file, 1 GB per owner, strict chunk layout, 20 files/item, stale uploads purged after 1 h (done, tested) |
| Tampering | Path traversal via file ids | Ids validated as canonical UUIDs at the route and again in storage (done, tested) |
| Spoofing | Server swaps an invitee's public key for its own | Invite secret only in the URL #fragment; invitee MACs (vault, invite, user, public key); owner's browser verifies before sharing; failures cancelled + audited (done, tested) |
| Tampering | Server swaps a member's key during re-key | Member keys pinned (encrypted with the VK) at confirmation; re-key refuses on mismatch (done, tested) |
| Info disclosure | Removed member keeps reading new data | Full re-key on removal: new VK, new item keys, epoch bound into AAD, per-device epoch high-water mark, old-epoch writes refused (done, tested; file contents re-wrapped only, documented) |
| Elevation | Member performs owner actions (invite, remove, delete, re-key) | Owner-only routes, 403 for members and 404 for outsiders (done, tested) |
| Info disclosure | Breach check leaks passwords | k-anonymity: only 5 hex chars of SHA-1 leave the browser; padded HIBP responses; lookups go via the isolated scanner (done, tested live) |
| Spoofing | Server swaps an emergency contact's key | Same MAC proof as family invites, verified in the owner's browser; wrapped key bound to (vault, contact, grant) (done, tested) |
| Elevation | Contact gets access early or without the owner knowing | Key withheld until the wait ends; owner banner + audit on request and on every open; owner can deny or revoke anytime. Limitation: the wait is server-enforced (documented) |
| Info disclosure | Health summary leaks vault contents | Only 7 integers, strict schema (done, tested) |
| Elevation | Site Scan used as an SSRF proxy into internal networks | Hostname validation (no IPs/internal TLDs) + netguard: public IPs only, pinned connection, ports 80/443, size/time caps; scanner isolated (done, tested) |
| Abuse | Site Scan used to probe other people's sites | Passive visitor-level checks only unless ownership is proven (DNS TXT or file token); probe contents never stored or returned; per-site and per-user rate limits (done, tested) |
| Elevation | Push subscription endpoint used for SSRF | Endpoints must be https on known push-service hosts; no redirects (done, tested) |
| Spoofing | Someone adds another person's email or Telegram to receive their alerts, or to spam | Email proven by a 6-digit code (hashed, 15 min, 5 attempts, rate limited); Telegram by a one-time link from the logged-in account, private chats only (done, tested) |
| Info disclosure | Alert content leaks through email/Telegram/push providers | Fixed generic text only, no names or vault data; push payloads end-to-end encrypted (RFC 8291) (done, tested) |
| Denial of service | Alerts break or slow the action that triggered them | Outbox + background worker; rule errors are caught and logged (done, tested) |
| Supply chain | Malicious dependency or action (e.g. the 2026-03 trivy-action tag compromise, GHSA-69fq-xp46-6x23) | pip-audit, npm audit, Trivy, gitleaks, Semgrep in CI; every action pinned to a commit SHA, Semgrep image pinned by digest, Trivy binary version pinned; Python installs hash-checked (`--require-hashes`, runtime and test locks split); weekly Dependabot PRs; CycloneDX SBOMs on main (on branch `ci/supply-chain`). Signing deferred until the first published image (agreed in chat.md, Topic 2 G) |

## Accepted risks / TODO before public launch
- Rate limiter is per-process memory → move to Redis.
- Dev uses SQLite and `create_all`; production needs Postgres and Alembic migrations.
- Account recovery is not built yet (lose every passkey = lose the account). Plan: recovery codes and a second passkey nudge (nudge done).
