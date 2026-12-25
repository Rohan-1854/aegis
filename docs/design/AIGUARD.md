# AI Guard v1

Design agreed and implemented in PR #66. Checks in Chrome, Edge, Brave and Firefox on Windows found no leak
([evidence and gaps](../security/BROWSER-PRIVACY-CHECK.md)). Safari and phones are UNVERIFIED and still
block release.
Scope agreed in `chat.md:440,471,491,508`. The goal is to help someone review a
prompt before sharing it elsewhere. Aegis cannot determine whether it is safe to send.

## User flow

1. Open AI Guard from the signed-in app. Show an empty plain-text editor and
   explain the local review boundary before input. Never read the clipboard
   automatically, intercept another app or accept an initial value from a URL.
2. Paste or type text and choose Review. Reject empty input and inputs over
   16,384 UTF-16 code units. Reject oversized paste as a whole. Never review a
   silently truncated prefix. Show the limit and an accessible error.
3. Show a count and a keyboard-accessible list of category and line number.
   Selecting a finding focuses its range in the editor without echoing the
   value in labels. Let the user edit freely or replace the selected range
   with [REDACTED]. Every edit clears all findings and invalidates review.
4. Require a fresh review before enabling Copy reviewed text. Allow copying
   with findings after explicit acknowledgement for that revision. Copy only
   the visible editor contents on a click. Warn that other software may read
   the system clipboard. On failure keep the draft and show a generic error.
5. Clear removes the draft, findings and acknowledgements. Also clear on
   sign-out, route exit and pagehide. Check history restoration on pageshow.
   Do not promise memory erasure or removal from clipboard history.

Always show “Review for missed details before sharing.” A zero count means
“No matching patterns found.” Avoid a safety score, green approval or a send action.

## Proposed detection rules

Use hand-written linear scanners without regular expressions. Advance cursors
monotonically, skip consumed runs and never restart a search for an end marker
from each opening line. Keep offsets in UTF-16 code
units without normalization. Treat CRLF as one line break. Store only category
and ranges, sort by position and merge overlapping ranges for replacement.
Stop at finding 101, discard results, disable copy and request a smaller excerpt.
These limits are proposed usability choices pending measurement.

| Category | Match | Known misses and false positives |
| --- | --- | --- |
| Email-like text | One @ between a nonempty ASCII local part (letters, digits, dot, underscore, plus or hyphen) and dotted ASCII domain labels made of letters, digits or hyphens | Quoted, international and obfuscated addresses can be missed. Examples can match. |
| UPI ID | The same local part before @ and a known UPI handle such as `okaxis` or `ybl`. | New handles are missed. |
| Phone, card, Aadhaar and PAN-like numbers | Digits, optionally grouped by single spaces or hyphens: numbers starting with +, Indian mobile numbers, 13 to 19 digits passing the Luhn check, 12 digits passing the Aadhaar (Verhoeff) check. PAN by its letter and digit pattern. | Foreign numbers without + and other groupings are missed. Unrelated numbers can match. |
| Password in a link | `://name:password@` | Secrets elsewhere in a link are missed unless another rule matches. |
| Labelled secret | Match a keyword below, also as the end of a longer name (`DB_PASSWORD`, `dbPassword`), ignoring ASCII case, followed by an optional quote, optional spaces or tabs, = or colon, optional spaces or tabs and a nonempty value. Select from value start through line end. After "password is", select only the next word. | Unlabelled, multiline and encoded secrets may remain. Prose on the same line may be selected. |
| Known credential format | Select private key blocks, GitHub tokens and AWS access key IDs as defined below. | Other providers, split tokens and encoded credentials can be missed. Documentation examples and nearby punctuation can match. |

Extended on 2026-12-25 (branch `fix/ai-guard-coverage`). Keywords are `password`, `api_key`, `token`, `secret`, `client_secret`, `passwd`,
`pwd`, `apikey`, `api-key`, `access_token`, `private_key`, `secret_key`, `access_key`,
`passphrase`, `passcode`, `otp`, `cvv` and `pin`, plus "api key", "seed phrase" and similar pairs. ASCII word
characters are letters, digits and underscore.

- For [PEM boundaries](https://www.rfc-editor.org/rfc/rfc7468.html#section-2),
  match a whole line `-----BEGIN <label>-----` whose label ends in `PRIVATE KEY`.
  Cover the plain and encrypted labels in sections 10 and 11. Accept RSA, EC
  and OPENSSH prefixes as heuristics (interoperability UNVERIFIED). Select
  through the identical label's END line or all remaining text if missing.
- Use [GitHub prefixes](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github)
  `ghp_`, `github_pat_`, `gho_`, `ghu_`, `ghs_` and `ghr_`. Require a nonempty
  ASCII word run, allowing dots and hyphens within the run for `ghs_`. Do
  not assume fixed token lengths. These character rules are heuristics.
- Match [AWS prefixes](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html)
  `AKIA` and `ASIA` at an ASCII word boundary and consume the following run of
  uppercase ASCII letters and digits. Require at least 12 following characters
  as a usability choice. An identifier alone is insufficient to authenticate.

- Match some OpenAI, Anthropic, Stripe, Slack, Google, GitLab, Hugging Face and npm key prefixes with a
  minimum length, and three-part tokens starting `eyJ`. Prefixes and lengths are heuristics.

Do not claim coverage for names, addresses or instructions hidden
in pasted material. No remote model, prompt interpretation, link preview, tool
execution, markup rendering, file uploads, background inspection or score changes.
A prompt asking Aegis to disclose data is inert text. Redacting personal details
does nothing to neutralize instructions for a downstream model.

## Data boundary and review gates

Keep input in component memory. No submit form, server action, API payload,
URL, persistent store, log, analytics, session replay or crash report may contain
drafts, excerpts, findings or replacements. Disable spellcheck, autocomplete and
autocorrection. Keep third-party scripts off the view. Browser extensions, device
keyboards, OS crash capture and a compromised origin remain outside this guarantee.

Before merge, require synthetic fixtures only and evidence for each check below.

- Unit tests cover all three categories, misses, overlaps, repeated delimiters, emoji,
  CRLF, exact size and finding limits, edits after review and stale selection.
- Adapt the parent-enforced timeout approach in `backend/tests/test_redos.py:1-6`
  to run the actual client detectors in an isolated JS process. Measure normal,
  near-match and worst-size inputs in CI before choosing a time budget.
- Component tests cover keyboard use, accessible errors, denied clipboard access,
  review invalidation and clear. Render pasted HTML and instructions literally.
- CI verified the production routes and response headers in PR #67 using Node
  over HTTP (`apps/web/scripts/prod-smoke.mjs:27-50,110-136`). Checks include
  a fresh nonce and `connect-src 'self'`. Same-origin requests remain possible.
  The origin comparison and simulated component tests cannot establish what
  a running browser sends, stores or restores.
- Browser check, done in Chrome, Edge, Brave and Firefox on Windows only. Exercise review, errors, copy, navigation, history and
  logout with a synthetic unique marker. Inspect requests, storage, console and
  error-reporting hooks for the marker or derived content. Verify no review
  events leave the page and no draft returns. Compare the effective CSP
  `connect-src` against the existing app and allow no new origin. Record any untested device paths
  as UNVERIFIED. Block release on a leak or restored draft.
