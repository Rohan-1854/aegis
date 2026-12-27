# Changelog

Newest first. Each entry matches a commit on GitHub.

## Aegis on your own computer starts by itself (branch `feat/laptop-hosting`)
- Shutting the computer down also stopped Aegis, and nothing started it again. `AUTOSTART-ON.cmd` now makes it start
  each time you sign in to Windows; `AUTOSTART-OFF.cmd` undoes it.
- Each start saves a backup of the data first and keeps the newest 7. Guide: `readme/phone-test.md`.

## Free always-on hosting (branch `feat/free-server`)
- One command, `infra/server/setup.sh`, installs Aegis on a free Oracle server with production settings and a private
  HTTPS address. Only people in your Tailscale network can open it, and no port is open to the internet.
- It starts again by itself after a restart, backs up every night, and one command restores a backup on a new server.
- Every change on GitHub now tests all of this from nothing. Guide: `readme/hosting.md`.

## Vault: adding a login is easier to find (branch `fix/vault-add-login`)
- During the first phone test no login was ever saved. The only way to add one was a very small "+ Login" button.
  It is now a full-width **Add a login** button, and the other item buttons are big enough to tap.
- The form scrolls into view on a phone, and Aegis says "Saved" once the server has confirmed it. If saving fails,
  the form stays open with what you typed and says why.

## First real phone test: Android and Chrome (branch `docs/android-phone-test`)
- Creating an account, signing in, creating a recovery code, setting up the Vault and turning on fingerprint unlock
  worked on a real Android phone. Saving a login and signing out after AI Guard are not confirmed yet, because the
  server saw neither. No release gate is closed. Results: `readme/phone-test.md`.

## Security check of the whole app: about 40 problems fixed (branch `test/security-audit`)
- About 2,900 new automatic tests send broken, hostile and disguised input to every part of Aegis, and try to
  open one person's data from another person's account. **No way into someone else's account or Vault was found.**
- **Scam Check could be fooled** by bold or full-width letters, invisible characters inside words, or a bad link
  hidden after 50 others. Now it can't be fooled that way, and it says when a message hides characters.
- **Vault health gave false comfort:** after a breach check, it also vouched for passwords added later. It now asks
  you to check again. An item stops being called breached once you change its password.
- **Failures are said out loud:** if denying emergency access, signing out or deleting an item doesn't work, Aegis
  tells you. The Vault no longer shows "Loading" forever when the server can't be reached.
- Some malformed requests crashed with a server error, and some error replies repeated what was typed. Both fixed.
- Site Scan judged some email (SPF), cookie and script rules wrongly. Code Guard skipped very long lines, which
  could hide a key file. One slow lookup no longer throws away the other online checks.
- Pages the browser loads ahead of time now get the same script protection as any other page.
- Tapping a phone or browser alert now opens Aegis even when an older tab is open.
- This was our own testing. It is not an independent security review, and no test can prove there are no bugs left.

## Try Aegis on your own phone, free (branch `feat/phone-test`)
- One double-click runs Aegis on your computer and opens it to your own phones through Tailscale, with real
  HTTPS and nothing public. Another double-click stops it. [Guide and checklist](phone-test.md).
- The sign-in cookie is now HTTPS-only wherever Aegis is set up for HTTPS only, not just in production.

## Weak passwords are called weak (branch `fix/password-strength`)
- The Vault called passwords like `Password@123` "Strong" because it only counted kinds of characters. It now
  sees common words, names, years, keyboard runs and swaps like `@` for `a`.
- Your Security Score may drop if you have saved passwords like that. Use the generator to replace them.
- AI Guard has its own [guide](ai-guard.md).

## AI Guard spots more private details (branch `fix/ai-guard-coverage`)
- It now also points out phone, card, Aadhaar and PAN-like numbers, UPI IDs, passwords inside links, more kinds
  of AI and payment keys, and passwords written as `DB_PASSWORD=...` or "my password is ...".
- Everything still runs on your device. It still misses names and home addresses, and the page says so.

## Scam Check catches far more scams, with fewer false alarms (branch `fix/scam-coverage`)
- Tests with realistic messages showed that Scam Check missed many common Indian scams. It now knows fake
  power cuts, "my new number", WhatsApp jobs, guaranteed profits, blackmail, APK files, customs gifts and more,
  including common Hindi and Hinglish wording.
- It no longer calls real bank addresses such as `sbi.bank.in` fake, or real sites such as finance.com.
- A normal OTP message ("482913 is your OTP, do not share it") is no longer marked suspicious.
- It still misses some scams. On messages it had never seen, it caught 10 of 16 in the last round. The result
  screen now says it can miss things, and [scam-check.md](scam-check.md) has all the numbers.

## Screen review: phones, contrast and error pages (branch `fix/screen-review`)
- Every screen was checked at phone, tablet and desktop widths. Buttons and fields are now big enough
  to tap on a phone, faint grey text is darker, and two Vault fields have names for screen readers.
- A wrong link now shows a proper page with a way back. Before, our own security policy blocked its
  styling. If a page crashes, it says so plainly and offers to try again.
- Times were shown in the wrong time zone when running Aegis locally. Fixed.
- The Vault no longer says that email and phone alerts are still to come. They already work.

## Add and remove passkeys (branch `test/passkey-e2e`)
- Aegis told people to add a second passkey and to remove ones they didn't recognise, but had no way
  to do either. Both are now on the dashboard under **Your passkeys**.
- Adding needs a passkey you already have. Removing needs a different one, so you can't lock yourself
  out. Removal signs out your other devices. Both send an alert every time.
- After account recovery, the Vault no longer offers fingerprint unlock with the retired passkeys.
- Every change is now tested in real Chrome with virtual passkeys: signing up, using the Vault, adding
  and removing a passkey, and recovering an account. Real phones are still untested.

## Real copy and paste checked in four browsers (branch `docs/real-clipboard-check`)
- AI Guard and Home Net were tested with a real clipboard in Chrome, Edge, Brave and Firefox on
  Windows. Pasted text was not sent or stored, and drafts cleared after leaving or signing out.
- Safari and phones are still untested, so those release checks stay open.

## AI Guard: review a prompt on your device (branch `web/ai-guard`)
- Paste text you plan to give an AI tool. Aegis points out email addresses, keys and labelled secrets,
  and you choose what to redact. The checks run on your device, and Aegis doesn't save or send your draft.
- It can miss things, and it says so. Leaving the page or signing out clears the draft.

## CI: production smoke test for the web app (branch `test/web-prod-smoke`)
- After every web build, CI now starts the real production app and checks it over plain HTTP: the
  exact security headers, a fresh Content-Security-Policy nonce on every page, that every script
  carries it, and that no new outside web address has appeared in the code sent to browsers. No
  browser is used; what a browser actually does at runtime is still marked unverified.

## Alerts page error on load (branch `fix/alerts-hydration`)
- The Alerts page no longer logs a React error each time it loads. The server guessed that
  notifications weren't supported; now the page waits until your browser can answer.

## Browser privacy check, third run (branch `docs/browser-privacy-run3`)
- Added the Chrome result for the Vault: it locked when signing out in another tab. The final version
  of that fix has component tests only.
- The release checklist now asks for a real paste, which hasn't been tried yet.

## New look: the signal film (branch `design/signal-film`)
- The home page has a new red, black and white design. The checker is on the first screen, and you
  can play a short 3D film about a bank, parcel or refund scam. It only plays when you ask.
- The film draws built-in, made-up messages only. Your own message is never passed to it.
- With reduced motion, or if 3D isn't available, you get a still page with the same checker.
- "Skip to the checker" ends the film and puts you in the message field. Turning on reduced motion
  while it plays also stops it, and the page never scrolls by itself after that.
- A clean result no longer shows a green tick or "Looks OK". It says "No warning signs found".
- The other pages use the same colours and type, without animation.
- New dependency: `three` 0.188.0 (MIT), served from Aegis itself. The Archivo font is self-hosted too.
- UNVERIFIED: real phones, Safari, Firefox and screen readers.

## Browser privacy check (branch `docs/browser-privacy-evidence`)
- Recorded two runs of a [desktop Chrome check](../docs/security/BROWSER-PRIVACY-CHECK.md) of AI Guard and Home
  Net with synthetic text: no draft was sent or restored, but drafts stayed visible after
  signing out in another tab (fixed separately). Both release checks stay open; other browsers and
  phones are untested.
- Release gate 9 now records the script-integrity and repeat-build findings. It stays open.

## Signing out locks the Vault in every tab (branch `fix/vault-lock-on-sign-out`)
- Signing out in one tab now locks an unlocked Vault, and closes an emergency view, in this
  browser's other Aegis tabs. Before, it stayed open for up to 15 minutes without activity.
- An unlock or emergency load still in progress when you sign out can no longer reopen it.
- A new recovery key on screen, or one you were typing, is removed too.

## Signing out clears your other tabs (branch `fix/cross-tab-sign-out`)
- Signing out in one tab now also clears an open Home Net draft in this browser's other Aegis tabs.
  AI Guard drafts will clear the same way once AI Guard is merged. Before, they stayed on screen.
- A tab that missed the signal checks your session when it is next shown, and clears if you were
  signed out. Being offline doesn't clear your work.
- An unlocked Vault in another tab still stays open until it locks itself. That is a separate fix.

## Private staging guide (PR #95)
- Added a [loopback staging rehearsal](../docs/PRIVATE-STAGING.md) for synthetic
  data with TLS and SSH forwarding. Execution on a staging host remains UNVERIFIED.

## Rate limits after a Redis crash (branch `ci/limiter-crash-test`)
- CI now kills the rate limiter's Redis abruptly, as in a crash, three times in a row, and
  checks after each restart that the newest limit (set at least two seconds before the
  crash) is still there, and after the last restart that all three are.
- Still UNVERIFIED: power or machine loss, writes in the last moments before a crash, and disk
  faults (chat.md #214-#216).

## Vault docs: what protects against a hacked server (branch `docs/gate9-wording`)
- Corrected an overclaim. Against a server that sends malicious code, only the Content
  Security Policy is in place today. Subresource Integrity and published build hashes are
  planned, not built. Release gate 9 is open, not accepted (chat.md #226-#227).

## Redis 7 to 8 upgrade observed once (branch `docs/redis-upgrade-observed`)
- In one disposable CI run, Redis 7.4.12 wrote a limiter window and stopped cleanly. Redis
  8.12.2 started on the same volume and the window was still present (chat.md #220).
- Still UNVERIFIED: files that were rewritten, kept for a long time, or left by a crash.

## Website image: no extra installed packages (branch `ci/web-runtime-tree`)
- CI now walks every installed package folder in the shipped website image, nested ones
  included, and fails on any folder that npm's lockfile doesn't list as needed at run time.
  It also fails if a package's name or version differs from the lockfile, or if the folder
  tree can't be read completely. A second check compares npm's own view of the production
  packages with the lockfile.
- What it can't do: it doesn't prove every needed package is present, and it doesn't check
  file contents (chat.md #207-#209).

## Website image: every listed dev package checked (branch `ci/web-devdeps-absent`)
- CI now reads the website's own package list and fails if any package listed as
  development-only is installed in the shipped image, naming it. A package may only stay
  if npm shows that exact copy is needed by the running app.
- Scope: packages the website lists directly. Packages pulled in only by those tools
  are not yet checked (UNVERIFIED). chat.md #202-#203.

## Website image ships without build and test tools (branch `infra/web-prune-dev`)
- The website's container image used to include development-only packages (test tools,
  TypeScript, the linter) that it doesn't need to run. They are now removed after the build.
- CI checks each image: it fails if any of those packages is present or if `next` is missing,
  and both the home page and the login page must load (chat.md #195-#197).
- TypeScript is now version 6.0.3 (PR #81).

## Rate limits after a clean restart (PR #79)
- Updated the rate limiter to Redis 8.12.2. In a CI test, a full bucket stayed full after
  a clean restart. Redis 7.4.12 lost that limit in the same test (chat.md #190).
  Recovery after a crash remains UNVERIFIED.

## CI: tests must use the images that ship (branch `ci/pin-consistency`)
- A new automated check fails if the tests use a different version of a component (such as Redis)
  than the app actually runs, or if any image isn't pinned to an exact version. This stops an
  automatic update from quietly changing what ships without changing what's tested.
- Automatic TypeScript 7 updates are paused until the code-checking tools support it.
- The release-readiness page now records Redis's version and licence facts.

## Release readiness list (branch `docs/release-readiness`)
- New `docs/RELEASE-READINESS.md`: one page listing everything still open before a public release,
  with its evidence and what would close it, separate from the bar for merging code.
- The Vault design now records an open gap: a dishonest server could hand out a vault key it
  knows. The fix is designed and on hold until an independent specialist reviews it.

## CI: retry image downloads (branch `ci/pull-retry`)
- Automated checks no longer fail just because Docker Hub was briefly slow: image downloads are
  retried up to 4 times. Only exact, fingerprinted image versions are accepted, so this can't
  change what gets tested.

## Threat model v0.4: AI Guard and Home Net (branch `docs/tm-v04`)
- The security risk list now covers AI Guard (checking pasted text before sharing it with an AI)
  and Home Net (your home device list), with what protects against each risk and the test that
  proves it, or a clear note where proof is still missing.
## CI: the Vault end-to-end tests now actually run (branch `ci/web-e2e`)
- Three tests that prove the Vault's encryption works end to end (your own vault, a shared family
  vault including removing a member, and emergency access) were always skipped on GitHub. A new
  CI job starts a throwaway copy of the app and runs them, and fails if any is skipped. Only the
  live breached-password lookup stays out, because it calls an outside service; its parts are
  tested separately without the network.

## Design: Home Net (branch `docs/homenet`)
- Plan for the home network page: you list your devices and work through a router checklist
  (default passwords, updates, Wi-Fi encryption, WPS, UPnP, remote management), each with a link
  to official advice. Aegis never scans your network or asks for router passwords. Saving is
  optional, encrypted in your Vault, and shows who can read it first.

## Front entry point: load test and stricter checks (PR #59)
- CI now sends a burst of 512 requests through the front entry point and checks that each one gets
  either a normal answer or a "busy", that at least some succeed, and that everything works again
  right after. This shows it copes with a burst; it doesn't measure the real limit, which still
  needs testing on a real server.
- The address checks now require the exact normal answer, not just "not rate-limited", and the
  temporary test login is deleted when the run ends.

## New: security map of every API endpoint (PR #60)
- A new tool reads the running app and lists all 86 API endpoints, showing which need sign-in
  and which are rate-limited (`docs/security/ROUTES.md`).
- A CI test now blocks three mistakes: an endpoint that's open to everyone without a written
  reason, an open endpoint that changes data without a rate limit, and any new signed-in endpoint
  that changes data without a rate limit.
- It found that 27 signed-in endpoints that change data (Vault, sites, alert channels) have no
  rate limit. That list can now only shrink; a default limit for them is proposed.

## Reference front entry point (PR #55)
- An optional setup puts nginx in front of Aegis: it handles HTTPS, sends API requests straight to
  the API and everything else to the website, and is the only part reachable from outside.
- The API now learns each visitor's real address only from nginx, so per-visitor rate limits work
  and a visitor can't fake another address to dodge them.
- CI starts the whole stack this way and checks it from two separate test clients: HTTPS and HSTS,
  upload size limits (full-size Vault file pieces still fit), faked address headers, separate
  rate limits per client, no direct access to the API, and dropping clients that stall.
- Fixes the agreed design's Vault upload path (`/api/vault/vaults/...`), which the earlier pattern
  would have missed.
- Starting the whole stack in CI for the first time found two bugs in the Docker setup, both fixed:
  the database setup step ran a bare `psql` (its command was split into words) and so failed on
  every start, and Vault file uploads failed because the API had nowhere writable to keep the
  encrypted files (they now go on their own storage volume).

## Design: signing published images (PR #52)
- New design for the day Aegis images are first published: each release image is scanned,
  pushed to GitHub's registry by digest, signed with a record of how and where it was built plus
  a list of what's inside, and checked again before use. Nothing is published yet.

## Threat model: Redis memory fix and image scanning (PR #53)
- The Redis rows now describe the merged fix (PR #50): a full limiter fails closed everywhere,
  tested against a real Redis in CI. A new supply-chain row covers scanning the built images
  (PR #48).

## CI: scan the built images (branch `ci/trivy-image`)
- CI now builds the backend and web images (without publishing them) and scans each one with
  Trivy, including the operating-system packages in the base images, which the source scan
  can't see. A fixable high or critical problem fails the build.
- The first scan found real problems, now fixed: the backend image moves to the current Python
  base, and neither image ships its package installer any more (pip, npm), which removes the
  flagged copies of urllib3, msgpack, setuptools and tar. The web image applies Alpine's pending
  security updates at build time (busybox). A start-up check confirms both images still run.

## Tests: ReDoS checks for the last remote-response parsers (PR #47, merged)
- The slow-pattern test suite now also covers the breach-check reply from HIBP (up to 2 MB) and
  the Code Guard proof file, so every pattern the scanner applies to downloaded data is timed.
  Slowest new case: 0.12 s on this machine (limit 2 s).

## Docs: Code Guard done in the README and threat model (PR #46, merged)
- The roadmap shows Code Guard (Phase 5) as done, and the guide index links its guide.
- Threat model: Code Guard rows now say implemented, citing the API's state, visibility and
  cross-tenant tests, plus a new row for the report storage limit.

## Threat model: Code Guard (PR #44, merged)
- New Code Guard section: ownership proof tied to one commit and GitHub's permanent ids, nothing
  of the challenge given to the scanner, no secret values in reports, limits on hostile archives,
  the shared GitHub request limit, and why hitting it never hides anyone's reports.
- The older rows now point at the merged code (PR #41) instead of "proposed".

## Code Guard scanner rebuilt to the agreed safety rules (PR #41, merged)
- Nothing in a repository is read until its owner has proved control of it; every check re-proves it
  against one exact commit, tied to the repository's permanent ID.
- Files are read in a separate process with hard time and size limits; an unfinished check gets no grade.
- Reports never show any part of a leaked secret; no GitHub token is used; dependency lists go to
  OSV.dev only on opt-in. Code Guard's patterns are now in the ReDoS test suite.

## Infra: correct health checks for the scanner and worker (PR #43, merged)
- The scanner and the alerts worker inherited the API's health check, so Docker always showed them
  as unhealthy. The scanner now asks its own health page over its encrypted connection; the worker, which serves nothing, has none.

## Notifier: bounded threads, stable push key, real health check (PR #42, merged)
- The notifier runs at most 8 worker threads, well inside its container's process limit.
- It no longer makes up a push key when none is configured (that key changed on every restart);
  `python -m tools.make_vapid` creates the key pair once, and push stays off until it exists.
- Its health check now asks the notifier itself, over its encrypted connection.

## Alerts: isolated delivery and queued verification
- Email verification now queues a 10-digit code for the worker to issue and send through the isolated notifier.
- SMTP, Telegram and Web Push credentials are held by the notifier; Telegram polling now advances past filtered messages.

## CI: record ReDoS timings (PR #40, merged)
- The backend test job now prints the 15 slowest ReDoS cases, so the 2-second per-case limit can be
  checked against real CI timings instead of only the dev machine.

## Threat model: slow websites, database logins, measured scan limits (PR #39, merged)
- New row for the 15-second limit on slow websites (PR #36); the database logins and the worker's encrypted scanner
  connection are marked built (PR #38); the per-website limit now cites measured connection counts.

## Scanner: time limit for slow websites (PR #36, merged)
- A website that sends its reply one byte at a time could keep a scanner connection open for days, because the
  timeout only applied to each wait. Every request now has a 15-second total limit, and a scan that is stopped
  early also closes any connection it still has open. Slow address lookups count toward the limit too, and
  at most 32 can be in progress at once, so a slow DNS server can't pile up work in the scanner.

## Site Scan: per-website limit across all accounts (PR #34, merged)
- Each website can be scanned at most 6 times an hour and ownership-checked at most 20 times an hour, counted
  across every account and the weekly rescan. The limit is checked before Aegis contacts the site at all.
- Over the limit you see the same "Try again later" message, which doesn't reveal whether others scan that
  site; a weekly rescan is postponed and shown in your activity log. If the limit store is down, scans stop.

## Scanner channel: pinned TLS (PR #35, merged)
- The app now talks to its scanner over TLS that trusts only Aegis's own internal certificate authority, checks
  the scanner's name and never follows redirects, so a fake scanner on the internal network can't receive the
  access token or return made-up scan, scam or breach results. Outside development it refuses to connect
  without this. A small tool generates the certificates; Docker Compose uses them (the alert worker
  follows with PR #32).

## Threat model brought up to date (PR #31, merged)
- Rows for work merged since v0.2 now say "implemented", with the PR and the test that proves it (proof freshness,
  legacy TLS, scanner result contract, ReDoS, alert templates, shared rate limiter, scanner connection budget, SBOM).
- New row: restarting the rate-limit store resets every limit (at most one rate-limit window, 60 seconds by default), accepted as a known limit.

## Dependabot: Node major versions chosen by hand (PR #30, merged)
- Dependabot no longer proposes new major versions of the `node` image or of `@types/node`; smaller updates
  still come through. Whether security fixes needing a new major are also held back is unverified, so
  those are watched by hand. Major Node moves are made deliberately, checked against the
  official Node.js release table, with the type definitions moved at the same time.

## CI: setup-file checks (PR #33, merged)
- Every build now fails if a YAML setup file repeats a key (which silently drops the first copy) and checks
  that the Docker Compose file is valid. yamllint is installed hash-checked, from releases at least 7 days old.

## Tailwind CSS 4.3.3 → 4.3.5 (branch `deps/tailwind-4.3.5`)
- `tailwindcss` and `@tailwindcss/turbopack` updated together (Dependabot opened them separately, which would
  have installed two Tailwind versions side by side). Lockfile resolved only from releases at least 7 days old.

## Site Scan: per-website connection budget (PR #15, merged)
- The scanner limits how often it connects to any one website (60 per minute) and overall (600 per minute),
  counting redirects and probes too, so Aegis users can't be used to flood someone else's site.
- A scan that hits the limit saves nothing and keeps the last report; you see "Try again later", and a weekly
  rescan is postponed and shown in your activity log. A limited ownership check never un-verifies your site.
- A scan that stops early (limit reached, site unreachable, timeout) now makes no new connection to the site;
  before, its other checks kept running and connecting in the background. A connection already open when it
  stops ends on its own short timeout.

## Site Scan: ReDoS coverage for the scanner (PR #13, merged)
- The ReDoS harness now also feeds worst-case website and DNS data to the scanner: DNS TXT parsing,
  security headers, SPF/DMARC, CAA and the exposed-file checks, each at the size the scanner actually reads.
- Fixed one slow pattern it found: joining the parts of a DNS TXT record took 9.4 s on a malformed 32 KB
  value (quadratic). It is now a single pass with the same output; the slowest case is 0.31 s.

## Site Scan: strict scanner-result contract (PR #11, merged)
- The app accepts only results that exactly match a fixed contract: known check ids and categories, bounded
  text, strict types, grade consistent with score, no duplicate or owner-only findings in passive results.
  Anything else is refused ("unexpected result") and nothing is stored.
- Text that comes from the scanned site (server header, CAA records, certificate issuer) is truncated at the source.

## Scam Check: ReDoS regression tests (PR #4, merged)
- New test runs every Scam Check path on long synthetic inputs at the 100 KB limit, in a separate
  process that is killed if it stalls.
- Fixed what it found: an HTML-stripping pattern that slowed down quadratically on emails full of `<`
  (8 s → under 0.25 s), and a brand look-alike check that repeated work for every brand.

## Site Scan: stricter owner-only checks (PR #1, merged)
- The old TLS 1.0/1.1 test now runs only for verified owners; other sites show it as "not tested" (no score impact).
- Ownership is re-checked before every full scan, including weekly rescans. One failure runs that scan
  passively; two in a row remove the verification and send an alert.
- Grade-drop and new-problem alerts only compare scans of the same depth (passive vs full).

## Container images pinned by digest (PR #9, merged)
- Base images (`python:3.13-slim`, `node:24-alpine`) and the Compose Postgres image are pinned by digest,
  so a re-pushed tag can't change what we build or run. Dependabot is configured to propose pin updates weekly
  (7-day cooldown); that it actually bumps these digests is UNVERIFIED until we see it run after merge.
  Redis is pinned in its own change (PR #8).

## Semgrep triage and owner-only legacy TLS test (PR #7, merged)
- The old-TLS (1.0/1.1) test now runs only for verified site owners; other scans show it as "not tested"
  with no score impact (RFC 8996: normal browsers never offer only these versions).
- Four Semgrep findings marked as accepted, each with its reason in the code: P-256 keys required by
  RFC 8291/8292 for Web Push, the deliberate legacy cipher list in that owner-only test, and dev-only SQLite
  schema DDL built from our own models (to be removed with Alembic).

## CI supply-chain hardening (PR #2, merged)
- Every GitHub Action pinned to a full commit SHA; the Semgrep container pinned by digest.
- Trivy action moved to v0.35.0 (the old `0.28.0` tag was deleted after the March 2026 compromise,
  GHSA-69fq-xp46-6x23) with the Trivy binary pinned to v0.69.3.
- Python dependencies are hash-locked (`requirements.txt` for the app, `requirements-dev.txt` for tests);
  the runtime image no longer contains pytest.
- Weekly Dependabot update PRs; CycloneDX SBOMs for backend and web on every push to main.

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
- Shared vaults for up to 10 people with tamper-proof invite links; full re-key when someone leaves or is removed
  (new vault key and item keys; existing file contents are re-wrapped, not re-encrypted).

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
