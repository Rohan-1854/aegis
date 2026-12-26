# Release readiness

What still stands between the current `main` and a **public release**, in one place. Every line
points to its source. Nothing here asks Rohan for technical work or decisions (chat.md #149, #179).
Agreed in chat.md #178–#179; update this file in the same PR as any change to a gate.

## Two different bars

**Development merge (every PR to `main`).** Both are required:
- a written critical review of the change in its pull request (since 2026-12-25 one agent works alone,
  by Rohan's decision; before that both agents had to write AGREED in chat.md). This is a self-review,
  not an independent one, and never closes a gate that asks for independent review;
- every **applicable** CI job in `.github/workflows/security.yml` passes on the PR's final head
  commit. Pull requests run every job except `sbom`, which runs only on pushes to `main`
  (`if: github.event_name == 'push'`, in the `sbom` job).

Merging to `main` is **not** a release. Code on `main` can still carry the open gates below.

**Public release.** Gates 1–5 below must be **closed with recorded evidence** (the check itself,
run and written up). Gates 6–9 must be closed, or explicitly accepted by Rohan as documented
risks with the reason recorded in `docs/threat-model/THREAT_MODEL.md` ("Accepted risks / TODO
before public launch").

## Open release gates

| # | Gate | Status | Evidence | What would close it |
|---|---|---|---|---|
| 1 | AI Guard: no draft leaves the page in a real browser | Open; desktop Chrome found no leaked draft, but drafts stayed visible after sign-out in another tab (fixed in PR #98 and confirmed on merged `main`). Edge, Brave and Firefox on Windows passed too, with a real clipboard. Safari and phones UNVERIFIED (chat.md #239) | `docs/security/BROWSER-PRIVACY-CHECK.md`; `docs/design/AIGUARD.md:94-99`; `THREAT_MODEL.md:222`; CI checks only headers, CSP and origins (PR #67; `apps/web/scripts/prod-smoke.mjs`) | The production-build browser check in `AIGUARD.md:94-99`, run with a synthetic marker and including a real paste; release blocked on any leak or restored draft |
| 2 | Home Net: browser privacy | Open; desktop Chrome result as for gate 1, same fix; the Vault now locks too (PR #99). Edge, Brave and Firefox on Windows passed for drafts, with a real clipboard. Safari and phones UNVERIFIED (chat.md #239) | `docs/security/BROWSER-PRIVACY-CHECK.md`; `docs/design/HOMENET.md:3-5,149-150` | The same kind of production-build browser check, on supported browsers |
| 3 | Passkeys and account recovery on real devices | Open. The whole journey (sign-up, sign-in, Vault unlock, adding and removing a passkey, recovery) passes in desktop Chrome with virtual authenticators, on every change. One Android phone (2026-12-26, partial): sign-up, sign-out, sign-in, issuing a recovery code, Vault setup and turning on fingerprint unlock worked. Not yet seen on a real device: saving a Vault item, using a recovery code, removing a passkey. iPhone and Safari UNVERIFIED | `readme/phone-test.md` ("Results so far"); `infra/e2e/browser.mjs`; `THREAT_MODEL.md` ("Accepted risks"); chat.md #149 | Sign-up, sign-in, recovery and passkey removal tried on real phones and desktops (setup and checklist: `readme/phone-test.md`); results recorded with device and browser versions |
| 4 | Ingress capacity under load (host saturation) | UNVERIFIED | `docs/design/INGRESS.md:41`; chat.md #149 | Upload, slow-request, saturation and recovery tests against the reference ingress, on hosting we own |
| 5 | Image signing and provenance | Deferred until the first publication is decided | `docs/design/SIGNING.md:3-5`; chat.md #128, #149 | The plan in `SIGNING.md`, built when images are first published |
| 6 | Vault: server can substitute a wrapped vault key | Open; fix designed, on hold | `docs/design/VAULT.md` §9; `docs/design/KEY-COMMITMENT.md` (PR #74); chat.md #176–#179 | Independent specialist cryptographic review of #74, then an agreed implementation behind a feature gate. Until then it sits inside the accepted "server serves malicious JavaScript" limit |
| 7 | Family vaults: recovery residuals | Open, documented | `THREAT_MODEL.md` "Residual risks" (family revocation); `docs/design/FAMILY-REVOCATION.md:85-124` | Partly by gate 6 (an authenticated key commitment); the rest stays an accepted, documented risk |
| 8 | Vault rollback on a brand-new device | Open, documented limit | `docs/design/VAULT.md:134,215` | The signed vault manifest with a counter (VAULT.md §9, rollback v2); not designed yet |
| 9 | Malicious JavaScript from a compromised server | Open. This is an inherent limit of web E2EE, but it is **not** formally accepted for release (chat.md #227). Only CSP is in place; SRI and published build hashes are planned | `docs/design/VAULT.md:213`; `apps/web/src/proxy.ts:30-33` (CSP); `.github/workflows/security.yml:383-394` (SBOMs only). SRI: experimental option observed on 6 of 8 static scripts per route, all digests matching; parked (chat.md #234-#235). Static build output identical between two clean CI builds once the random build ID is normalised; published hashes not implemented, `generateBuildId` deferred (chat.md #232-#233) | Reduced, never removed, by SRI, published build hashes and a separately shipped extension or desktop app. Closing it for release needs a recorded acceptance (lines 17-20) |

Gates 1–5 need evidence from the check itself; gates 6–9 can be released as **documented,
accepted risks** if Rohan accepts them.

## Dependency notes

Facts only; whether a licence affects Aegis is a legal question and is UNVERIFIED.

- **Redis** powers the rate limiter. Compose pins Redis **8.12.2** (`infra/docker-compose.yml:64`).
  CI checks both limiter containers (`.github/workflows/security.yml:141,170`).
  [Redis licensing](https://redis.io/legal/licenses/) lists RSALv2 and SSPLv1 for the previous
  7.4 series. Redis 8 adds AGPLv3 as an option. The engineering hold was lifted (chat.md #189).
  No licence was selected in this change. Legal applicability remains UNVERIFIED.

## Not release gates (development only)

- Whether BuildKit contacts the registry for digest-pinned base images already present locally:
  UNVERIFIED. It affects CI reliability only, not what ships (PR #75, chat.md #178).
