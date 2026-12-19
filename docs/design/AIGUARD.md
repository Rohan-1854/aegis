# AI Guard v1

Proposed for review. Implementation and browser behaviour are UNVERIFIED.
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

Use bounded linear scans over the editor value. Keep offsets in UTF-16 code
units without normalization. Treat CRLF as one line break. Store only category
and ranges, sort by position and merge overlapping ranges for replacement.
Stop at finding 101, discard results, disable copy and request a smaller excerpt.
These limits are proposed usability choices pending measurement.

| Category | Match | Known misses and false positives |
| --- | --- | --- |
| Email-like text | One @ between a nonempty ASCII local part (letters, digits, dot, underscore, plus or hyphen) and dotted ASCII domain labels made of letters, digits or hyphens | Quoted, international and obfuscated addresses can be missed. Examples can match. |
| Labelled secret | Case-insensitive password, api_key or token as a whole word followed by optional horizontal whitespace, = or colon, optional horizontal whitespace and a nonempty value. Select from value start through line end. | Unlabelled, multiline and encoded secrets may remain. Prose on the same line may be selected. |

Do not claim coverage for names, phone numbers, addresses or instructions hidden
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

- Unit tests cover both rules, misses, overlaps, repeated delimiters, emoji,
  CRLF, exact size and finding limits, edits after review and stale selection.
- Adapt the parent-enforced timeout approach in `backend/tests/test_redos.py:1-6`
  to run the actual client detectors in an isolated JS process. Measure normal,
  near-match and worst-size inputs in CI before choosing a time budget.
- Component tests cover keyboard use, accessible errors, denied clipboard access,
  review invalidation and clear. Render pasted HTML and instructions literally.
- In a production build, exercise review, errors, copy, navigation, history and
  logout with a synthetic unique marker. Inspect requests, storage, console and
  error-reporting hooks for the marker or derived content. Verify no review
  events leave the page and no draft returns. Record any untested device paths
  as UNVERIFIED. Block release on a leak or restored draft.
