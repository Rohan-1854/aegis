# Home Net v1: design (Phase 7)

**Status** Agreed design, implemented in PR #69 (merged `e2a1b0e`, chat.md #170). Checks in Chrome,
Edge, Brave and Firefox on Windows found no leak ([evidence](../security/BROWSER-PRIVACY-CHECK.md)); Safari and
phones are UNVERIFIED.
Scope agreed earlier in `chat.md:440,491,508`: a user-entered device inventory, a guided router
hygiene checklist, optional encrypted Vault storage with the audience shown before saving, and
deletion controls. Home Net does not change any score.

## What it is not

No network discovery, scanning or probing; no router credentials; no changes to the router; no
remote access; nothing sent to Aegis servers except an encrypted Vault item if the user chooses to
save. This is deliberate: Aegis never scans systems it doesn't own, and a website can't do it
properly anyway. Under the WICG Local Network Access spec, a public site's requests to private
ranges (10/8, 172.16/12, 192.168/16, link-local and others) need a user permission prompt in Chrome,
launching in Chrome 142 ([spec](https://wicg.github.io/local-network-access/),
[Chrome blog](https://developer.chrome.com/blog/local-network-access)). Even then they are only HTTP
fetches, not port probes. Other browsers' plans are not stated in those sources.

## User flow

```mermaid
flowchart LR
    I[Type in devices] --> C[Answer checklist]
    C --> G[Read guidance]
    G --> S{Save?}
    S -->|no| D[Discarded on leave]
    S -->|yes| V[Encrypted Vault item]
```

1. **Inventory.** The user adds devices by hand: a name, a kind (router, phone, computer, TV,
   camera, speaker, other), where it is, and whether it still gets updates (yes, no, don't know).
   There is no password, PIN, Wi-Fi key or serial-number field. A fixed note warns: "Never type
   passwords or Wi-Fi keys here."
2. **Router checklist.** One question per item below, answered "done", "not yet", "not sure" or
   "doesn't apply". Each answer shows short guidance in plain language and the source link. Aegis
   doesn't check the answers; it can't see the router.
3. **Summary.** A count of "not yet" and "not sure" answers, each linked to its guidance. No score,
   no colours that imply safe or unsafe, and nothing is shared with other modules.
4. **Save (optional).** Saving is off by default; unsaved work lives only in page memory and is
   cleared on sign-out, leaving the page and `pagehide`. To save, the user picks a vault. Before
   the save button works the page states who can read it. Personal vault: "you", plus any emergency
   contacts once their access takes effect (emergency access covers only the personal vault,
   `backend/app/modules/vault/emergency.py:3,94`). Family vault: its named members.
5. **Delete.** One action deletes the saved item; the Vault's existing deletion rules apply. A
   "clear" action empties unsaved work.

## Checklist and sources

| Item | Guidance | Source |
| --- | --- | --- |
| Router admin password changed from the default | "Change your router's administrator password to help protect it from an attack using default credentials." | [CISA][cisa] |
| Router firmware up to date, automatic updates on if offered | "Check your router manufacturer's website to ensure you are running the latest firmware version"; "some routers have the option to turn on automatic updates" | [CISA][cisa]; [NCSC][ncsc-upd] |
| Router and devices still supported | "You should replace unsupported software and devices as soon as you are able." | [NCSC][ncsc-upd] |
| Strongest Wi-Fi encryption the router offers | "Use the strongest encryption protocol available", naming WPA3 Personal. WPA2 as a fallback is not stated there (UNVERIFIED) | [CISA][cisa] |
| WPS off | "Disable Wi-Fi Protected Setup (WPS)." | [CISA][cisa] |
| UPnP off unless needed | "disable UPnP unless you have a specific need for it" | [CISA][cisa] |
| Remote management off | "Disable remote management." | [CISA][cisa] |
| Default passwords changed on smart devices | "If the device comes with a default password, change it." | [NCSC][ncsc-smart] |

The CISA page is marked "Archived Content" (released 2021-02-01). The checklist cites it only for
advice that NCSC or vendor guidance doesn't contradict, and the items are reviewed when sources
change. A separate guest network for smart devices is left out of v1: no source read so far states
it (NSA's home-network guidance would be the candidate, but its PDF refused automated download, so it
is UNVERIFIED).

[cisa]: https://www.cisa.gov/news-events/news/home-network-security
[ncsc-upd]: https://www.ncsc.gov.uk/collection/device-security-guidance/managing-deployed-devices/keeping-devices-and-software-up-to-date
[ncsc-smart]: https://www.ncsc.gov.uk/guidance/smart-devices-in-the-home

## Data and storage

- **No new server endpoints and no new server-readable data.** A saved inventory is a new
  client-side Vault item type `homenet` (beside `login`, `note`, `card`, `id`, `emergency` in
  `apps/web/src/lib/vault/items.ts:4`), encrypted in the browser like every other item. The server
  stores ciphertext only, within the existing item limit (`MAX_ITEM_CT`, about 72 KiB,
  `backend/app/modules/vault/schemas.py:11`).
- **Versioned payload.** `ItemValue.fields` is a string map (`items.ts:68-71`), so the item keeps
  one field, `homenet`, holding JSON:
  `{"v": 1, "devices": [{"name", "kind", "location", "updates"}], "checklist": {"<item id>": "<answer>"}}`.
  `kind`, `updates` and every answer are closed enums; checklist ids are a fixed list.
- **Validate after every decrypt, not only before save.** Parse strictly: reject unknown keys,
  wrong types, out-of-range enums, more than 100 devices or fields over 80 characters.
  - **Malformed:** show an error and offer delete only; never render part of it.
  - **Newer version (`v` greater than supported):** show "saved by a newer version of Aegis" read-only;
    no edit or save, so an older client can't overwrite fields it doesn't understand.
- **Only Home Net edits it.** The generic item editor treats `homenet` items as read-only and links
  to Home Net, so a generic edit can't drop the payload or its fields.
- **Fixed-size padding.** Items are already padded before encryption, but to 1 KiB steps
  (`pad(data, bucket = 1024)`, ISO/IEC 7816-4, `apps/web/src/lib/crypto/core.ts:213-235`), which
  would still show roughly how many devices someone has. `homenet` items use the same `pad()` with
  a 32 KiB bucket, so every saved inventory has the same ciphertext length.
  - **Hard cap 32,767 bytes.** `pad()` always adds a one-byte `0x80` marker and rounds up
    (`core.ts:215-219`), so exactly 32,768 bytes would pad to 65,536 and reveal the item is
    unusually large. The entire serialised `ItemValue` (title, escaped nested JSON, everything
    `encryptJson` stringifies) must be at most **32,767 UTF-8 bytes**, measured with
    `TextEncoder` after serialisation; anything larger is refused with a clear error.
  - **Every encryption path keeps the bucket.** Create and update enforce the same size limit
    (`apps/web/src/lib/crypto/keyring.ts:146-182`). During family key rotation the client
    authenticates the original padded bytes and encrypts them unchanged under a fresh item key
    with the next version (`apps/web/src/lib/crypto/family.ts:162-176`). This preserves the
    32 KiB bucket on normal saves. Nonstandard oversized items retain their existing length.
    Expanding a 70,000-byte item to a 96 KiB bucket would exceed the server limit and prevent
    rotation (`apps/web/src/lib/crypto/family.test.ts:40-81`). Authentication failures still
    stop rotation. 32 KiB of plaintext stays well inside
  `MAX_ITEM_CT` after encryption and base64. Item id, version, key epoch and timestamps stay
  visible to the server, as for every Vault item (`schemas.py:79-84,156-158`).
- **Audience, checked at save time.** The audience statement is rebuilt from a fresh membership
  load whenever the chosen vault changes and again immediately before the save request. If
  membership can't be loaded, saving is disabled ("can't confirm who can read this vault"). If the
  audience changed since the user confirmed it, the save stops and asks again. The statement also
  says that people added to the vault later (family members, emergency contacts) will be able to
  read it. Membership can still change between the final check and the server write. The
  client check and the write are separate operations (`apps/web/src/components/vault/HomeNet.tsx:79-105`).
- **Bounded input:** checked before encryption with a clear error, never silently truncated.
- **Rendering:** every field is shown as text (React text nodes), never as HTML or links.
- **No logs, analytics or telemetry** contain inventory or checklist content.

## Threats

| Threat | Mitigation |
| --- | --- |
| The inventory is a map for an attacker (which camera, which old router) | Saved only by choice, only encrypted in the Vault; audience stated before saving |
| A family member or emergency contact reads it unexpectedly | The save step names everyone who can read the chosen vault: family members, or for the personal vault its emergency contacts |
| The user types a router or Wi-Fi password into a free-text field | No secret fields; a fixed warning; free text limited to names and locations. A detector is out of scope (AI Guard covers pasted secrets separately) |
| The checklist gives wrong or outdated advice | Each item cites its source; archived sources are marked; items without a source are left out |
| Someone reads "all done" as "my network is safe" | No score, no green state; the summary says Aegis cannot check the router |
| Stored XSS through device names | Text rendering only; component tests with markup in every field |

## Tests before merge

- Unit: inventory limits (count, field lengths, serialised size), checklist state, clear and
  delete.
- Component: keyboard use, accessible errors, markup rendered as text, the audience statement for
  a personal vault with and without emergency contacts, and for a family vault, and that saving is impossible before it's shown.
- Round trip: save, reload and decrypt in a test vault; delete removes it.
- Validation: malformed JSON, unknown keys, bad enums, over-limit lists and fields, a newer `v`
  (read-only, no save), and a generic-editor save attempt (blocked).
- Audience: vault switch, membership change between confirmation and save (save stops), and
  membership load failure (save disabled).
- Padding: two inventories of 1 and 100 devices produce ciphertexts of equal length; a payload of
  32,767 bytes pads to 32,768 and one of 32,768 is refused; the same at the boundary with
  multibyte characters (a 3-byte character crossing 32,767); a `homenet` item still has a
  32 KiB ciphertext after a family-vault re-key.
- Leak check in a production build with a unique marker in every field: the marker appears in **no
  request at all**, the encrypted Vault write included (which proves it is encrypted), nor in
  storage, the console or error reporting.
- Real browsers: Chrome, Edge, Brave and Firefox on Windows tried ([evidence and gaps](../security/BROWSER-PRIVACY-CHECK.md));
  others UNVERIFIED until tried.
