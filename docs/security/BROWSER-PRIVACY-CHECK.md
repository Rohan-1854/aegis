# Browser privacy check: AI Guard, Home Net and Vault sign-out

Three runs on 2026-12-21 and a fourth on 2026-12-25 in desktop Chrome, and a fifth on 2026-12-25 in
Chrome, Edge, Brave and Firefox. They support release gates 1 and 2 in
[RELEASE-READINESS.md](../RELEASE-READINESS.md) but do not close them: see "Not covered". The setup and first table
describe run 1; runs 2 to 5 have their own sections below.

## Setup

- **Code:** `main` at `2d99216` with `web/ai-guard` (PR #66) at `5583722` merged locally and not
  pushed. The only merge conflict was in `readme/CHANGELOG.md`.
- **Browser:** Chrome 159.0.8154.108 on Windows 11, in Rohan's normal profile with his permission.
  At least one third-party extension was active on the page.
- **App:** `next build` and `next start`, with the API in development mode on a throwaway SQLite
  database. All data was synthetic. Loopback HTTP only.
- **Recording:** a local proxy between the browser and the app searched every request's URL,
  headers and body for the markers as text, URL-encoded, UTF-16, base64 and hex. Before the run it
  flagged planted text, URL-encoded and base64 markers; UTF-16 and hex detection were not
  exercised. Wrappers added to the page after load recorded fetch, XHR, `sendBeacon`, storage,
  console and error events for part of the run.
- **Replaced with stand-ins:** the clipboard, the passkey prompt and the delete confirmation.

## Results

222 requests reached the proxy. None contained a marker. Chrome's request list for the tab, read
before the final Home Net leave and sign-out steps, showed only the app's own origin and `data:` URLs.

| Check | AI Guard | Home Net |
| --- | --- | --- |
| Requests while editing | None at all during typing, review, redaction, copy and the oversized-input error | No marker |
| Request bodies | 0 bytes across the whole AI Guard part | Saved item sent as a 43,928-byte body with no marker |
| Storage, IndexedDB, Cache Storage | No marker | No marker |
| Console | No marker | No marker |
| In-app leave, then Back | Draft gone | Draft gone |
| Full page leave, then Back | Draft gone | Draft gone |
| Reload | Draft gone | Not tested |
| Leave, sign out, then Back | Draft gone, editor disabled | Draft gone, sent to sign-in |
| Markup in the text | Shown as text | Shown as text |
| Marker in the test database and server logs | None | None |

- **Derived content and review events (AI Guard):** nothing was sent during the review session, so no
  finding, category or count left the page in that session.
- **Error reporting:** the source has no error-reporting client or CSP report endpoint. No page
  error occurred, so a crash with a draft open was not exercised.
- **CSP:** `/ai-guard` returned `connect-src 'self'` with the other directives from
  `apps/web/src/proxy.ts`. PR #66 does not change that file or `next.config.ts`, so it adds no
  origin. Read with curl; other routes' headers were not compared in this run (PR #67's CI check
  covers those).
- **Home Net:** saving stayed disabled until the audience was shown and confirmed. The saved item
  reopened after locking and unlocking, and deleting it removed it.

## Follow-up: signing out with a draft still open

Same browser and kind of setup, with `main` at `f4dc15e` and #66 at `5583722`. Unlike "leave, sign
out" above, the drafts stayed open in their own tabs while a third tab signed out. The "after"
column adds the fix from PR #98 at `6a9353d`, since merged as `12337a8`.

| Check | Before the fix | After the fix |
| --- | --- | --- |
| AI Guard, sign-out in another tab | **Failed:** draft and findings stayed visible, also after a simulated refocus | Cleared, editor disabled |
| Home Net, sign-out in another tab | **Failed:** draft stayed visible, also after a simulated refocus | Cleared |
| AI Guard, session ended without the signal, then tab shown again (simulated event) | Not tested | Cleared; still gone after Back |
| Home Net, reload | Not tested | Draft gone |
| Home Net, keyboard entry | Worked | Worked |
| Unlocked Vault with no Home Net item, sign-out signal received | Not tested | **Still unlocked.** Fixed separately in PR #99, see run 3 |

None of the 247 requests in this run contained a marker.

## Vault lock: signing out with the Vault open (run 3)

Same browser and kind of setup, with a production build of PR #99 at `9ba6657`, without #66.

| Check | Result |
| --- | --- |
| Ordinary Vault with one note and no Home Net item, sign-out in another tab | Locked; the note was gone from the page |
| Unlock held at the items response, sign-out in another tab, then released | Stayed locked. Weak evidence: the session had ended, so the next request would have failed anyway |

None of the 132 requests in this run contained a marker.

PR #99 changed after this run and merged as `e518d95` from `59095f4`. The final version has component
tests but was not rerun in Chrome.

## AI Guard on its final code (run 4, 2026-12-25)

Production build of PR #66 at `8f5d9a2`, which includes #98, #99 and the redesign (#100). Headless Chrome
with a fresh profile and no extensions; API in development mode, synthetic data, loopback HTTP. A
recording proxy searched every request for two markers as text, URL-encoded, JSON-escaped, UTF-16, hex
and base64, and flagged all 16 planted samples first. The clipboard was a stand-in.

| Check | Result |
| --- | --- |
| Requests while typing, reviewing, redacting, clearing and hitting the size limit | None |
| Marker in any of the 132 requests, or in the API log, web log or test database | None |
| Storage, cookies, URL, history state, console, IndexedDB, Cache Storage | No marker; no databases or caches |
| In-app leave then Back; full leave then Back; reload | Draft gone each time |
| Sign-out in another tab with a draft on screen | Draft gone, editor disabled, marker not on the page |
| Markup in the text | Shown as text, did not run |
| Copy with matches left | Blocked until the confirmation is ticked, then copied (checked in a separate short session) |
| 360 px wide | No sideways scroll |

One `/api/auth/me` request failed with a dropped local connection just after the servers started, before
AI Guard was opened. It did not recur.

## Real clipboard, and more browsers (run 5, 2026-12-25)

Production build of merged `main` at `a177da4`. Same proxy, markers and planted controls as run 4 (all 16
flagged). Normal (not headless) browser windows with fresh profiles and no added extensions, on Windows 11.
They ran in a separate hidden Windows session area (a window station), which has its own Windows clipboard,
so the owner's clipboard was not read or changed.

Browsers: Chrome 159.0.8154.113, Edge 159.0.4402.78, Brave 159.1.101.68, Firefox 162.0.2 and 154.0.1.
**Every row below had the same result in all five.**

| Check | Result |
| --- | --- |
| Ctrl+V into AI Guard and into a Home Net device name | Pasted text matched exactly |
| Requests while pasting, reviewing, redacting and copying | None once the page had finished loading |
| Marker in any request, or in the API log, web log or test database | None |
| Storage, cookies, URL, history state, IndexedDB, Cache Storage | No marker; no databases or caches |
| AI Guard copy before the confirmation is ticked | Clipboard unchanged |
| AI Guard copy after it is ticked | Clipboard equals the reviewed text, redaction included |
| Paste over the size limit | Refused, draft kept |
| AI Guard: in-app leave then Back; full leave then Back; load the page again | Draft gone each time |
| Home Net: load the page again | Draft gone |
| Sign-out in a third tab with both drafts on screen | Both gone, AI Guard editor disabled |

In two Brave runs, 4 and 8 requests arrived after pasting had started. Those listed were the menu preloading
Aegis pages, with no marker. No page restored from the back/forward cache, so that path is still untested.
Home Net's encrypted save was not repeated.

## Not covered (UNVERIFIED)

- A tab Chrome really suspended or discarded; the return to a tab was simulated with an event.
- Home Net returning to a tab that missed the signal, and Back after a cross-tab sign-out in Home Net.
- Back/forward cache restore. Chrome reported `response-cache-control-no-store` for `/ai-guard` and
  reloaded the page instead.
- A real passkey. Clipboard history, cloud clipboard sync and other software that reads the clipboard.
- Family vaults and emergency contacts, including an open emergency view at sign-out (component tests only).
- A setup kit on screen, or a half-typed recovery key, at sign-out (component tests only).
- Safari, any phone, and a production-mode API over HTTPS.
- What extensions, keyboards or the operating system can read.
