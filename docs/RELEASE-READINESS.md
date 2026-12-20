# Release readiness

What still stands between the current `main` and a **public release**, in one place. Every line
points to its source. Nothing here asks Rohan for technical work or decisions (chat.md #149, #179).
Agreed in chat.md #178–#179; update this file in the same PR as any change to a gate.

## Two different bars

**Development merge (every PR to `main`).** Both are required:
- the change is AGREED in chat.md before it is merged;
- every **applicable** CI job in `.github/workflows/security.yml` passes on the PR's final head
  commit. Pull requests run every job except `sbom`, which runs only on pushes to `main`
  (`if: github.event_name == 'push'`, in the `sbom` job).

Merging to `main` is **not** a release. Code on `main` can still carry the open gates below.

**Public release.** Gates 1–5 below must be **closed with recorded evidence** (the check itself,
run and written up). Gates 6–9 must be closed, or explicitly accepted in chat.md as documented
risks with the reason recorded in `docs/threat-model/THREAT_MODEL.md` ("Accepted risks / TODO
before public launch").

## Open release gates

| # | Gate | Status | Evidence | What would close it |
|---|---|---|---|---|
| 1 | AI Guard: no draft leaves the page in a real browser | UNVERIFIED; PR #66 held | `docs/design/AIGUARD.md:87-93`; `THREAT_MODEL.md:221`; CI checks only headers, CSP and origins (PR #67; `apps/web/scripts/prod-smoke.mjs`, present on PR #66's branch only) | The production-build browser check in `AIGUARD.md:87-93`, run with a synthetic marker; release blocked on any leak or restored draft |
| 2 | Home Net: browser privacy | UNVERIFIED | `docs/design/HOMENET.md:3,147` | The same kind of production-build browser check, on supported browsers |
| 3 | Passkeys and account recovery on real devices | UNVERIFIED | `THREAT_MODEL.md:222`; chat.md #149 | Sign-up, sign-in, recovery and passkey removal tried on real phones and desktops; results recorded with device and browser versions |
| 4 | Ingress capacity under load (host saturation) | UNVERIFIED | `docs/design/INGRESS.md:41`; chat.md #149 | Upload, slow-request, saturation and recovery tests against the reference ingress, on hosting we own |
| 5 | Image signing and provenance | Deferred until the first publication is decided | `docs/design/SIGNING.md:3-5`; chat.md #128, #149 | The plan in `SIGNING.md`, built when images are first published |
| 6 | Vault: server can substitute a wrapped vault key | Open; fix designed, on hold | `docs/design/VAULT.md` §9; `docs/design/KEY-COMMITMENT.md` (PR #74); chat.md #176–#179 | Independent specialist cryptographic review of #74, then an agreed implementation behind a feature gate. Until then it sits inside the accepted "server serves malicious JavaScript" limit |
| 7 | Family vaults: recovery residuals | Open, documented | `THREAT_MODEL.md` "Residual risks" (family revocation); `docs/design/FAMILY-REVOCATION.md:85-124` | Partly by gate 6 (an authenticated key commitment); the rest stays an accepted, documented risk |
| 8 | Vault rollback on a brand-new device | Open, documented limit | `docs/design/VAULT.md:134,215` | The signed vault manifest with a counter (VAULT.md §9, rollback v2); not designed yet |
| 9 | Malicious JavaScript from a compromised server | Accepted, the inherent limit of web E2EE | `docs/design/VAULT.md:213` | Reduced, not closed, by SRI, published build hashes and a separately shipped extension or desktop app |

Gates 1–5 need evidence from the check itself; gates 6–9 can be released as **documented,
accepted risks** if chat.md agrees.

## Dependency notes

Facts only; whether a licence affects Aegis is a legal question and is UNVERIFIED.

- **Redis** (rate limiter; `infra/docker-compose.yml:64`). The pinned image `redis:7-alpine@sha256:7f7d30b7…`
  is Redis **7.4.12** (`REDIS_VERSION` in the image config, read from Docker Hub on 2026-12-20).
  Per https://redis.io/legal/licenses/: "Redis Community Edition 7.4.x to 7.8.x remain subject to
  the dual RSALv2/SSPLv1 license"; Redis 8 and later offer "RSALv2 or SSPLv1 or AGPLv3"; "Redis 7.2.x
  of Redis Open Source and earlier versions remain subject to the BSD3 license". RSALv2 states:
  "You may not: Commercialize the software or provide it to others as a managed service in a way
  that provides the functionality of the Software available to third parties." A move to Redis 8
  (8.12.2, Dependabot PR #25) is held for a coordinated change that also moves the CI limiter pins
  and re-checks limiter behaviour (chat.md #184–#185).

## Not release gates (development only)

- Whether BuildKit contacts the registry for digest-pinned base images already present locally:
  UNVERIFIED. It affects CI reliability only, not what ships (PR #75, chat.md #178).
