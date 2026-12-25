# Aegis threat model (v0.4, Phases 0–7)

Method: STRIDE per component. Revisit at the start of every phase.
v0.2 (2026-12-18) adds a STRIDE refresh for Site Scan and Alerts, reviewed and agreed by both
agents in `chat.md` (Topic 3, messages #7–#10). v0.3 (2026-12-20) adds Code Guard (Phase 5):
the scanner side and its API client (PR #41) and the API routes, stored state and dashboard
(PR #45) are merged (chat.md #92–#124).
v0.4 (2026-12-20) adds AI Guard (Phase 6; design PR #63, implementation PR #66, held) and Home Net
(Phase 7; design PR #64, implementation PR #69, merged `e2a1b0e`) (chat.md #150–#163).

## Data flows

One diagram per trust boundary. Arrows are the only allowed directions.

**Internet edge**

```mermaid
flowchart LR
  B[Browser] -->|HTTPS| W[Next.js web]
  W -->|edge net| A[API]
```

**Data plane (no internet)**

```mermaid
flowchart LR
  A[API] --> P[(Postgres)]
  A --> R[(Redis)]
```

**Outbound requests (only the scanner reaches the internet today)**

```mermaid
flowchart LR
  A[API] -->|token, scan net| S[Scanner]
  S -->|netguard| I((Internet))
```

**Alert delivery (notifier)**

```mermaid
flowchart LR
  A[API worker] -->|TLS + token| N[Notifier]
  N --> M((SMTP / Telegram / Push))
```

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
| DoS | Scan or auth flooding | Per-IP and per-account rate limits in shared Redis (PR #8), 100 KB input cap (done) |
| DoS | ReDoS in scam rules | Bounded regexes, 100 KB input cap; ReDoS regression harness (`backend/tests/test_redos.py`) runs every engine path on pumped synthetic inputs at the cap in a child process with a parent-enforced deadline. It found and fixed a quadratic HTML tag-strip regex (8.0 s → linear) and a brands × labels loop (1.0 s → 0.2 s). Code Guard's patterns are covered too: 1 MiB files of near-2,000-character lines, slowest 1.12 s locally (PR #41). Scanner regexes on remote responses are covered at the byte caps the scanner reads: Site Scan headers, DoH TXT/CAA, email records and probe bodies; the HIBP range reply (2 MB) and the Code Guard proof file (4 KiB), slowest 0.12 s locally (PR #47) |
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
| Spoofing | Attacker adds a third party's destination | Email requires a ten-digit code (`backend/app/modules/alerts/worker.py:187`, `backend/tests/test_alerts.py:234-291`). Telegram requires private chat and signed-in confirmation (below). |
| Info disclosure | Alert content leaks through email/Telegram/push providers | Fixed generic text only, no names or vault data; push payloads end-to-end encrypted (RFC 8291) (done, tested) |
| Denial of service | Alerts break or slow the action that triggered them | Outbox + background worker; rule errors are caught and logged (done, tested) |
| Info disclosure | Removed family member reads existing files | Full re-key re-encrypts items and re-wraps file keys, but file *contents* are not re-encrypted, so someone who kept an old file key can still read files they could already read as a member (documented; `apps/web/src/lib/crypto/family.ts:175-178`) |
| Supply chain | Malicious dependency or action (e.g. the 2026-03 trivy-action tag compromise, GHSA-69fq-xp46-6x23) | pip-audit, npm audit, Trivy, gitleaks, Semgrep in CI; every action pinned to a commit SHA, Semgrep image pinned by digest, Trivy binary version pinned; Python installs hash-checked (`--require-hashes`, runtime and test locks split); weekly Dependabot PRs with a 7-day cooldown; CycloneDX SBOM uploaded by CI on main (PR #2; artifact `sbom` seen in run 50474148602 at `ba78ca7`). Signing deferred until the first published image (agreed in chat.md, Topic 2 G) |
| Supply chain | Known-vulnerable packages inside the shipped images (base-image OS packages and bundled tools), which a source-tree scan can't see | CI builds the backend and web images (never pushed) and scans each with the pinned Trivy (HIGH/CRITICAL, fixable only, fails the build), then starts them: backend imports its three services, web serves `/` with 200. pip (backend) and npm (web) are removed from the runtime images, which removed the flagged bundled copies of urllib3, msgpack, setuptools and tar. The web image applies Alpine security updates at build time until a clean base exists (removal condition in `apps/web/Dockerfile`) | implemented (PR #48) | `.github/workflows/security.yml` job `trivy-image` |

## Phase 3–4 refresh (v0.2)

Status: **implemented** (in `main`), **on branch** (code on a pushed branch or open PR, not merged), **proposed**
(agreed design, no code yet) or **accepted risk**. Evidence is kept separate from the control.

| STRIDE | Threat | Control | Status | Evidence |
|---|---|---|---|---|
| Spoofing | Ownership proof goes stale when a domain changes hands, so deep checks keep running for the new owner | Fresh proof before every deep scan; only an exact `dns`/`file` answer counts. Absent proof: 1st → passive, 2 in a row → un-verify + generic alert. Unavailable check (scanner down, malformed reply): passive, audited as `site.verify_unavailable`, counter untouched | implemented (PR #1) | `backend/tests/test_sitescan.py::test_deep_scan_needs_fresh_proof` |
| Elevation / abuse | Passive mode offers a TLS 1.0/1.1-only handshake, which no normal browser does (RFC 8996) | Legacy TLS test only for verified owners; shown as "not tested" otherwise | implemented (PR #7) | `test_passive_scan_never_offers_legacy_tls` |
| Spoofing | A substituted scanner or notifier on the internal network receives the shared token or plaintext alerts, or fabricates results | Server-authenticated TLS with a pinned internal trust root and hostname check, a distinct bearer token per service, no redirects, fail-closed config (plain HTTP only when `env=development`); the CA key is discarded after issuing the server certificate | scanner: implemented for the API (PR #35) and the worker (PR #38); notifier: agreed design, not built | `backend/tests/test_scanner_tls.py` (`test_real_scanner_over_tls`, `test_real_scanner_with_wrong_ca_or_name_is_refused`, `test_certificate_from_another_ca_is_refused_before_the_token_is_sent`, `test_misconfiguration_fails_closed`) |
| Tampering | Compromised scanner returns crafted results that are stored as-is | Strict bounded schema for scanner responses, unknown fields rejected | Site Scan: implemented (PR #11). Code Guard client: implemented (PR #41): 8 MiB byte cap before decoding, identity encoding only, exact complete/partial key sets | `backend/tests/test_sitescan_schema.py::test_contract_violations_are_refused`; `backend/tests/test_codeguard_client.py` |
| Tampering | DNS answers trusted without DNSSEC validation | Answers come over HTTPS from the DoH resolver (Cloudflare), which we trust | accepted risk | `backend/scanner/sitescan.py:47-48` |
| DoS | Malformed DoH data (an unclosed TXT quote) costs scanner CPU: the old parsing regex was quadratic, and Python can't interrupt it. This is about input-processing cost, separate from whether we trust the resolver | Single-pass TXT parser with the same output; scanner inputs covered by the ReDoS harness at the sizes the scanner reads | implemented (PR #13) | `tests/test_redos.py::test_unclosed_txt_quote_is_linear` (local timing only; exploitability UNVERIFIED) |
| DoS | A site drips its reply (one byte just inside the per-read timeout) or stalls DNS, holding scanner threads for days; anyone may run a passive scan of any site | Whole-call deadline in `safe_request` (15 s, DNS included; bound = deadline + timeout + 0.1 s), checked before each lookup and before each connect; a watchdog shuts the socket down on deadline or when the scan is abandoned; a cut-short read is never a result; at most 32 lookups in flight (below the scanner's `pids_limit`), refused when full | implemented (PR #36) | `backend/tests/test_request_deadline.py` (loopback drip server: 20 bytes at 0.5 s under a 1 s timeout took 9.5 s before, 2.5 s after with a 2 s deadline) |
| Spoofing | A stolen session rotates the recovery code or an old credential survives recovery | Require a fresh session-bound passkey assertion for issuance. Reserve the code for one ceremony, replace credentials and revoke old sessions atomically. | implemented (#58) | `backend/tests/test_account_recovery.py:73-180,238`, `backend/tests/test_runtime_roles.py:188` |
| Spoofing | A stolen session adds the attacker's passkey to keep access, or removes the owner's | Adding needs a fresh confirmation from an existing passkey, removing one from a **different** passkey. Challenges are single-use and bound to the session, and for removal to the passkey. The API has no DELETE on credentials: `aegis_retire_passkey` checks the account, the session and the remaining passkey, one removal at a time. Other sessions end and the Vault wrap for that passkey is deleted. Every change sends a high-severity alert. Residual: someone holding both a session and one of the owner's passkeys can do both | implemented | `backend/tests/test_passkeys.py`; `backend/tests/test_runtime_roles.py` (`test_passkey_removal_gate`, `test_two_passkeys_cannot_remove_each_other`); `infra/e2e/browser.mjs` |
| Repudiation | Telegram activation goes unrecorded | Audit activation without the chat ID or code | implemented (#56) | `backend/tests/test_alerts.py:428-466` |
| Spoofing | A leaked Telegram link redirects alerts | The private chat stays pending until signed-in confirmation within ten minutes. Five failures invalidate the code. Notify prior channels subject to the delivery budget. | implemented (#56) | `backend/tests/test_alerts.py:428-505`, `backend/tests/test_runtime_roles.py:101-128` |
| Info disclosure | Alert text that leaves the app (email, Telegram, push) carries site hosts, repository names or finding titles | Fixed external template per alert kind; details stay in-app | implemented (PR #5) | `backend/tests/test_alerts.py::test_external_messages_are_generic` |
| DoS / abuse | Many accounts aim scans at the same third-party host | Scanner-side per-host and total connection budget, charged before DNS or connect, covering redirects and probes; over budget the scan fails whole, keeps the last report, and scheduled rescans are deferred and audited. An abandoned scan starts no new connection (cooperative stop, rechecked at each redirect hop). API-side budget across accounts (layer A): 6 scans and 20 ownership checks per host per hour, charged before any outbound work including the fresh-proof check; generic 429; limiter outage fails closed. Measured offline with `backend/tools/count_scan_attempts.py` in one scenario, an unreachable site (refused connections, no traffic): a passive scan makes 5 attempts at the site plus 4 DoH lookups, a deep scan 13 plus 4. Each scan's fresh-proof check (`/site-verify`) adds 1 site fetch when the DNS record is absent (`sitescan.py` `verify`, file fallback, `max_redirects=0`), as does each standalone verify. Layer A per site per hour: unreachable-site scenario 6 x (13 + 1) + 20 x 1 = 104 attempts; code-derived worst case with full redirect chains 6 x (25 + 1) + 20 = 176 (redirect counts are code-derived, not measured). That is an hourly average under 3 a minute, but layer A allows the 6 scans in a burst (6 x 26 = 156 in one minute), so it does not by itself keep a site under a per-minute rate: layer B (60 attempts per destination per minute) is the per-minute bound, and a burst past it fails that scan whole (nothing stored) | implemented (scanner side PR #15, API side PR #34) | `backend/tests/test_scan_budget.py` (`test_per_host_cap_and_window`, `test_charged_before_dns_or_connect`, `test_abandoned_scan_leaves_no_work_behind`, `test_redirect_after_cancellation_starts_no_connection`); `backend/tests/test_scan_host_budget.py` |
| DoS / abuse | Verification emails spam third parties | Limit verification requests by account, IP, destination and global budget. Count legacy destination records during rotation. | implemented (#54) | `backend/tests/test_alerts.py:169-233`, `backend/tests/test_runtime_roles.py:31` |
| DoS | Notification flooding | Limit external fan-out per account across channel deletion. Only account recovery completion bypasses the cap. | implemented (#57) | `backend/tests/test_alerts.py:329-357`, `backend/tests/test_runtime_roles.py:129-165` |
| DoS | Provider failure silently stops alerts | Retry transient failures, disable gone subscriptions and expose aggregate dead-letter categories to operators without message bodies. | implemented (#57) | `backend/tests/test_alerts.py:358-393`, `backend/tests/test_runtime_roles.py:166-187` |
| DoS | Request floods exhaust API workers | Reference ingress (nginx): `max_conns=32` per upstream without keepalive, 1 MiB default body (1100k on the Vault chunk path only), 10 s header / 15 s body / 30 s upstream-read timeouts, request bodies buffered before reaching the API. Burst tolerance: 512 requests, 128 at a time, get only 200s or 502s (at least one 200) and the API answers normally straight after; in CI all 512 got 200, so the connection cap was never reached. This is not a saturation or latency test. Still open: real capacity and behaviour at the cap on a real host | partly implemented (PR #55; burst check PR #59) | `infra/ingress/ci.sh` (CI job `ingress`): body-limit, slow-header, burst and recovery checks |
| DoS | An account floods signed-in writes | Explicit limits take precedence. Other signed-in writes share 120 requests per account per window by default. Six containment actions remain available during exhaustion and outages. A stolen session can repeatedly revoke other sessions and sign the owner out. Passkey verification for that action remains open. | implemented (#61) with residual risk | `backend/app/core/security.py:119-142,175-205`, `backend/tests/test_write_budget.py:18-65`, `backend/tests/test_route_inventory.py:63`, `backend/tests/test_vault_family.py:277-294`, `docs/security/ROUTES.md` |
| DoS | Redis outage | Limited routes fail closed (503) on any Redis error. Exception: signed-in `GET /api/vault/keys` stays available on Redis **transport** failures only (connection refused, timeout); out-of-memory, authentication and permission errors fail closed for every bucket, `vault_keys` included. The limiter script starts with `#!lua`, so Redis refuses it whole when over `maxmemory` instead of running it part-way. Sign-out and emergency deny have no limiter, so an outage doesn't affect them | implemented (PR #8; OOM change PR #50) | `backend/tests/test_limits.py::test_outage_policy`, `::test_connection_refusal`, `::test_vault_keys_fail_closed_on_non_transport_redis_errors`, `::test_vault_keys_remain_available_on_transport_errors`, `::test_real_redis_oom_fails_closed_for_vault_keys` (CI, against a real Redis 8.12.2 with a 1-byte `maxmemory`) |
| Spoofing | Client forges `X-Forwarded-For` to get a fresh rate-limit bucket per request | Proxy headers not trusted (`--no-proxy-headers`); limits keyed on the TCP peer, IPv6 by /64, and on the account after sign-in | implemented (PR #8); behind the reference ingress the API trusts forwarded headers only from nginx's fixed address, and nginx replaces them with its peer (PR #55) | `test_limits.py::test_ip_and_account_limits`; `test_proxy_headers.py` (Uvicorn 0.58 chain selection, `*` never used); CI job `ingress`: six forged-header forms all charge the real client, and claiming another client's address doesn't escape the limit |
| DoS | Behind the web container every client shares one rate-limit bucket, so one abuser locks everyone out | Release gate: dedicated ingress that overwrites (never appends) the client-address header from its own peer; API trusts only that ingress's fixed address; API port reachable only through it; web→API server calls keyed separately (none exist: all API calls are browser-side) | reference implementation (PR #55); release gate stays until a production host uses it | CI job `ingress`: two client addresses get separate buckets; API listens only on the ingress network and isn't reachable from clients or from web |
| DoS | Limiter Redis fills up: distinct keys (many /64s) accumulate over a whole window, which a concurrency ceiling alone can't bound | `maxmemory` + `noeviction` (PR #8), so limited routes fail closed rather than run unlimited. `maxmemory 0` (which Redis treats as no limit) is refused by the start script. A real saturation test now runs in CI (PR #50). Still needed: a global admission budget and memory alerts | partly implemented (PR #8, #50) | `infra/redis-limiter.sh`; `test_limits.py::test_real_redis_oom_fails_closed_for_vault_keys`; CI check that every zero form of `maxmemory` is refused |
| DoS | Losing a limiter window during restart gives a caller fresh attempts | CI fills a bucket, restarts the same container and checks that another attempt is still limited. Limiter data lives in the named volume `limiterdata:/data` (`infra/docker-compose.yml`), so recreating the container keeps it. With `appendfsync everysec` (`infra/redis-limiter.sh:22`), treat recent limits as potentially lost after a crash; a lost bucket gives at most one fresh window (`rate_limit_window_seconds`, default 60 s, `backend/app/core/config.py:59`; uncapped, so a longer configured window loses more). In one disposable CI run, Redis 7.4.12 wrote a limiter window and stopped cleanly. Redis 8.12.2 started on the same volume and the window was still present (chat.md #220, run 50655174377). Append-only files that went through rewrites, long histories or a crash before the upgrade are UNVERIFIED. If Redis cannot start, the outage policy above applies until service is restored. | implemented (PR #79) for a clean restart, observed twice on 8.12.2 in CI. Redis process crash: CI kills the limiter with SIGKILL three times per run, each window seeded at least two seconds before the kill, and checks the newest window after each start and all three after the final start (chat.md #214-#216). Crash risks still UNVERIFIED: power or host loss, writes in the last moments before a crash, and disk faults. 7.4→8 upgrade: observed once in CI from a clean stop (chat.md #220); rewritten, long-lived or crash-stopped files UNVERIFIED | `backend/tools/limiter_restart.py:29-33`, `.github/workflows/security.yml:174-193` (clean restart, then the crash cycles). The same probe retained the window on 8.12.2 (runs 50620307980 and 50622196127, chat.md #192) and lost it on 7.4.12 (control run 50621586657, chat.md #190). |
| Elevation | Code Guard analyses repositories the user doesn't control | See the Code Guard section below | implemented (scanner PR #41, API PR #45) | below |

## Code Guard (Phase 5, v0.3)

Code Guard reads public GitHub repositories whose owner proved control. The scanner holds no
GitHub token; the API holds the challenge and the account binding. Agreed in chat.md #92–#110.

| STRIDE | Threat | Control | Status | Evidence |
|---|---|---|---|---|
| Spoofing / elevation | Someone scans a repository they don't control, or keeps scanning after losing it | Proof file `.well-known/aegis-verify.txt` on the default branch, read at the exact commit that is then scanned; bound to GitHub's numeric repository id and owner id (stored only after a successful first proof); every scan proves again; only a 404 means "no proof" | implemented (scanner PR #41, API lifecycle PR #45) | `backend/tests/test_codeguard_api.py` (`test_expired_pending_challenge_persists_expired_state`, `test_reissue_clears_identity_and_all_reports`, `test_first_identity_mismatch_never_pins_ids`); `test_runtime_roles.py::test_codeguard_rls_hides_and_protects_other_tenant_rows` (Postgres: tenants can't see, change or delete each other's repositories or reports); `backend/tests/test_codeguard_scanner.py` (`test_no_source_is_read_without_the_proof`, `test_repository_identity_is_the_immutable_id_not_the_name`, `test_proof_and_snapshot_are_bound_to_one_commit`, `test_change_of_owner_needs_a_new_proof`, `test_only_404_means_no_proof`) |
| Info disclosure | The scanner or its logs learn the ownership challenge | The scanner gets only the challenge's SHA-256; the client refuses anything else before sending | implemented (PR #41) | `test_scanner_gets_only_the_digest_and_raw_challenge_is_not_accepted`; `test_codeguard_client.py::test_raw_challenge_is_refused_before_sending` |
| Info disclosure | A report shows part of a leaked secret | Findings carry kind, severity and line only; no value, prefix or length | implemented (PR #41) | `test_secret_report_has_no_value_prefix_or_length` |
| DoS | A hostile archive (zip bomb, huge member count, slow parse) exhausts scanner memory or CPU | Tarball downloaded by commit SHA (16 MiB cap, one redirect, to codeload.github.com only); stream parse counting every expanded byte (64 MiB) and member (40,000); parse in a separate process with memory and CPU limits and a 60 s deadline; one analysis at a time; a cut-short parse has no score, grade or checks | implemented (PR #41) | `test_expanded_bytes_are_counted_including_skipped_content`, `test_parent_kills_parser_at_deadline`, `test_partial_result_has_no_grade_score_or_checks`; CI step "Code Guard peak memory": 166.2 MiB measured, scanner + parser, under the 256 MiB container limit |
| DoS / abuse | Scans exhaust GitHub's unauthenticated limit (60 an hour per IP), blocking every user | 50 GitHub requests an hour, charged before sending; stop when GitHub reports 10 or fewer left, or on any 403/429 (its wait time, else an hour); no retries. Counted in memory per scanner process, so run one scanner instance | implemented (PR #41) | `test_budget_charges_before_sending_and_stops_at_the_cap`, `test_reserve_of_ten_is_left_for_other_users_of_the_ip`, `test_rate_limit_status_without_headers_holds_a_full_hour` |
| DoS (cross-tenant) | One user's heavy scanning uses up the shared GitHub limit (per egress IP) and the scanner's 50-an-hour budget, so other users' scans can't run | Shared-limit answers are "busy" (429: no state change), not "unavailable" (503: findings hidden), so they never hide anyone's existing reports. Residual: new scans for every user return busy until the GitHub hold or the budget window clears (at most an hour); existing reports stay visible only under the 8-day rule. Classification residual: GitHub documents its primary and secondary rate-limit errors as 403 or 429 (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api), and the scanner maps every GitHub 403 to busy; whether a 403 on these public endpoints can mean something other than a rate limit is UNVERIFIED. If it can, that case shows "busy" instead of "unavailable". It never authorizes a scan, and missing proof is never treated as success | implemented (scanner PR #41, API PR #45) | `test_codeguard_api.py::test_busy_preserves_state_and_last_proved_at`, `test_github_rate_limit_is_busy_and_real_outage_is_unavailable`, `test_proof_read_failure_is_try_later_not_no_proof` |
| Tampering | A compromised or broken scanner returns oversized or crafted results | See the Tampering row in the Phase 3–4 table (byte cap, exact schema, bounded fields) | implemented (PR #41) | `test_codeguard_client.py` |
| Info disclosure | Dependency names sent to a third party | OSV.dev lookup only when the owner opts in | implemented (PR #41) | `test_dependencies_go_to_osv_only_on_opt_in` |
| Spoofing | Stale findings shown after proof is lost or can't be checked | Report reads make no scanner call; shown only if verified, proved within 8 days, and not marked unavailable; proof loss marks the repository lost and sends a generic alert | implemented (PR #45) | `backend/tests/test_codeguard_api.py` (`test_unavailable_hides_report_and_success_restores_fixed_expiry`, `test_proof_loss_marks_lost_and_emits_one_generic_alert`, `test_stale_report_is_hidden`) |
| DoS (storage) | An owner crafts a repository whose reports fill the database | A report is stored only if its compact JSON is at most 1 MiB, and 5 are kept per repository (10 repositories per account): at most 50 MiB of report JSON per account, plus database overhead. A larger result is shown once, not stored, and older reports are cleared so stale findings can't resurface. Reports can't be edited by the API's database login (no UPDATE grant) | implemented (PR #45) | `test_codeguard_api.py` (`test_serialized_report_byte_limit_is_inclusive_and_exact`, `test_oversized_result_is_returned_once_and_clears_stored_reports`, `test_report_retention_is_five`) |

Not verified: whether a repository transfer keeps GitHub's numeric repository id (GitHub's docs don't say). The owner-id check needs a new proof after any owner change either way.

## AI Guard (Phase 6, v0.4)

AI Guard reviews text the user pastes, in the browser only, for patterns that look like personal or
secret data before the user shares it with an AI tool. Design `docs/design/AIGUARD.md` (PR #63);
implementation merged in PR #66, detection extended on 2026-12-25. Safari and phones are still untested
(`docs/security/BROWSER-PRIVACY-CHECK.md`), which blocks release.

| STRIDE | Threat | Control | Status | Evidence |
|---|---|---|---|---|
| Info disclosure | The draft leaves the page: sent to the API, stored, logged or put in a URL | Text held in component memory only; no form, server action or API payload carries it; the AI Guard component itself makes one request, `GET /api/auth/me`, with no body (the shared navigation bar separately polls alerts, `apps/web/src/components/Nav.tsx:25-40`; it never sees the draft); cleared on `pagehide`, sign-out and unmount; spellcheck, autocomplete and autocorrect off | in PR #66; **browser runtime UNVERIFIED** (no browser runs, chat.md #157) | `apps/web/src/app/ai-guard/page.test.tsx` ("keeps a synthetic marker local through selection, redaction, review and explicit copy", component rendered alone: `fetch` recorded; `XMLHttpRequest`, `WebSocket`, `EventSource`, `navigator.sendBeacon`, `localStorage`, `sessionStorage` and `indexedDB` replaced with a recorder that must stay unused; the `log`, `error`, `warn`, `info`, `debug`, `trace`, `table` and `dir` console methods spied on; the marker appears only in the clipboard call). APIs not in that list are not covered |
| Info disclosure | A dependency or later change sends data to a new outside origin | CSP `connect-src 'self'` (`apps/web/src/proxy.ts:19`). CI checks the delivered CSP exactly and compares the absolute origins in shipped client JS against a reviewed baseline. Same-origin `/api` calls are **not** blocked by CSP; the component test covers those | implemented in CI (PR #67, merged into `web/ai-guard`) | `apps/web/scripts/prod-smoke.mjs`, `scripts/prod-smoke-origins.json`; shown to fail on a changed `connect-src` and on a new origin |
| Info disclosure | Copied text is read by other software through the clipboard | Copy only on an explicit button press, after review and acknowledgement of remaining matches; the page warns that other software may read the clipboard and that Clear doesn't erase clipboard history | in PR #66 | `page.test.tsx` ("preserves the draft on copy failure and clears on an auth change") |
| Info disclosure | Browser extensions, device keyboards or OS crash capture see the draft | Outside Aegis's control. The page notice names extensions and keyboards; OS crash capture is stated in the design only | accepted risk | `apps/web/src/app/ai-guard/page.tsx` (notice text); `docs/design/AIGUARD.md` (data boundary) |
| Spoofing (false assurance) | The user treats "no matches" as "safe to share" | No score or green state; "No matching patterns found" plus a fixed notice listing what is not covered (names, phone numbers, split or encoded secrets, other formats); the copy button needs a fresh review after any edit | in PR #66 | `page.test.tsx` (copy button absent after an edit) |
| Tampering / elevation | Pasted text carries instructions for the downstream AI model (prompt injection) | **Not addressed, and stated so:** redaction can't neutralise instructions; the page says so | accepted limitation | `docs/design/AIGUARD.md` ("Redacting personal details does nothing to neutralize instructions") |
| DoS | A crafted paste makes the detectors take super-linear time and freezes the tab | Hand-written linear scanners, no regular expressions; 16,384 UTF-16 unit input cap; at most 100 findings | in PR #66 | `apps/web/src/lib/ai-guard.timing.test.ts`: 32 worst-case inputs at the limit in a child process killed on stall; slowest 16 ms measured locally (budget 500 ms); self-test proves a quadratic detector is caught |
| Tampering | Pasted HTML runs as markup in the results | Findings are rendered as React text; categories and offsets only, never the matched text as HTML | in PR #66 | `page.test.tsx` (pasted `<b>` doesn't create an element) |

## Home Net (Phase 7, v0.4)

Home Net is a user-typed inventory of home devices plus a sourced router checklist. Aegis does no
discovery, probing or router access. Design `docs/design/HOMENET.md` (PR #64); implementation in
PR #69, merged to main as `e2a1b0e` (chat.md #161–#170). "Status" below describes main. Paths are
under `apps/web/src/`.

| STRIDE | Threat | Control | Status | Evidence |
|---|---|---|---|---|
| Info disclosure | The saved inventory is a map for an attacker (which camera, which outdated router) | Saved only by choice, as an end-to-end encrypted Vault item; no new server endpoints; the server sees ciphertext only | in PR #69 | `lib/crypto/vault.e2e.test.ts` (a unique marker in a device's name and location never appears in any request body; encrypted round trip and delete), which runs in CI once PR #70 lands |
| Info disclosure | Ciphertext length reveals how many devices someone has | `homenet` items padded to a fixed 32 KiB bucket; a new or edited item over 32,767 UTF-8 bytes is refused; a family-vault re-key re-encrypts each item's authenticated padded bytes unchanged, so it never resizes, parses or refuses an item | in PR #69 | `lib/crypto/family.test.ts` ("keeps Home Net the same size on create, update and rotation": 1 and 100 devices, multibyte boundary; "rotates an existing 40000/70000-byte Home Net item without resizing or dropping it") |
| Info disclosure | A family member or emergency contact reads it unexpectedly | Before saving, the page names who can read the chosen vault: family members, or for the personal vault its emergency contacts (emergency access covers only the personal vault, `backend/app/modules/vault/emergency.py:3,94`); membership reloaded before the save, which fails closed if it can't load. Residual: a membership change between that reload and the server write isn't caught (`docs/design/HOMENET.md`) | in PR #69 | `lib/vault/home.test.ts` ("names the audience, excludes unclaimed invites and refuses missing member information"); `components/vault/HomeNet.test.tsx` ("requires re-confirmation on membership change…", "discloses emergency access even without contacts and fails closed on refresh failure") |
| Tampering | A malformed or newer-version item breaks the page, or an older client drops fields | Strict validation after every decrypt; malformed items are delete-only and never partly rendered; a newer version is read-only; the generic item editor treats `homenet` as read-only | in PR #69 | `lib/vault/home.test.ts` ("accepts 100 devices, rejects malformed data without exposing a partial item"); `HomeNet.test.tsx` ("renders device markup literally and blocks edits for unknown versions") |
| Info disclosure | The user types a router or Wi-Fi password into a free-text field | No secret fields; a fixed warning; free text limited to names and locations (80 characters) | in PR #69 | `components/vault/HomeNet.tsx` (fields and warning); `lib/vault/home.test.ts` (length limits) |
| Spoofing (false assurance) | The checklist gives wrong or outdated advice, or "all done" reads as "my network is safe" | Each item cites its official source (CISA, NCSC); archived sources are marked; unsourced items are left out; no score or green state | in PR #69 | `docs/design/HOMENET.md` (checklist table) |
| Elevation (legal) | Aegis touches networks or devices it doesn't own | No discovery, scanning, probing, credentials or router changes; Home Net makes no requests to local or private addresses. Browsers are adding user-permission gates for such requests (WICG Local Network Access; Chrome), so a site should not rely on reaching them | by design | `docs/design/HOMENET.md` ("What it is not") |

## Accepted risks / TODO before public launch
- Rate limiter is shared Redis (PR #8); public rollout also needs the ingress (table above).
- Dev uses SQLite; Postgres with Alembic migrations is in CI (PR #6, #10). Row-level security policies and separate least-privilege database logins (API, worker, migrator; file-backed passwords; provisioning tested in CI) are implemented (PR #38, which replaced #14 and #32).
- **Family revocation (chat.md #162, implementation under review).** Membership ends
  before rotation. PostgreSQL and client integration checks passed on 776838c
  (chat.md #172). Unreadable items can delay the return of writes, but cannot retain
  the revoked member's API access. Already authorized reads, old keys and copies
  remain outside revocation. See `backend/tests/test_vault_family.py:149-308`,
  `backend/tests/test_runtime_roles.py:593-625` and
  `apps/web/src/lib/crypto/family.e2e.test.ts:69-111`.
- **Residual risks.** All members lose write access until the owner completes recovery.
  A dishonest server can report a pin mismatch to induce needless removal. Never
  override the pin. A missing vault name or complete authentication failure leaves
  recovery frozen and offers no deletion (apps/web/src/lib/crypto/family.test.ts:134-160).
  Verify the key independently before re-inviting. Only approve
  deletion after checking the exact local failure list and retrying. A compromised
  owner session can revoke members, and the server cannot prove that the owner's
  client actually attempted decryption (`docs/design/FAMILY-REVOCATION.md:85-124`).
  The vault-name check stops a server bug from serving the wrong key, not a dishonest server:
  ECIES wrapping doesn't authenticate the sender, so such a server can wrap a key of its own to
  the owner and encrypt a matching name under it. The no-deletion rule when nothing authenticates
  stops a total wipe; a dishonest server that also fabricates one authenticating entry could still
  steer the owner into approving deletion of the real, unreadable entries. That gains it nothing it
  couldn't do by deleting ciphertext directly, except an owner-approved record. A fix needs an
  authenticated commitment to each epoch's key (for example signed by the owner's identity key);
  not designed yet (chat.md #174).
- AI Guard's runtime privacy: checks in Chrome, Edge, Brave and Firefox on Windows found no leaked draft, but one stayed visible after sign-out in another tab until PR #98
  ([evidence and gaps](../security/BROWSER-PRIVACY-CHECK.md)). Safari and phones are UNVERIFIED. CI verifies the delivered headers, CSP and client origins only (PR #67).
- Recovery and passkeys pass in desktop Chrome with virtual authenticators on every change (`infra/e2e/browser.mjs`). Real devices remain UNVERIFIED. Losing every passkey and the recovery code still risks lockout. Account recovery does not restore the Vault key (see the Vault spoofing row above).
