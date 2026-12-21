# Aegis Vault: design (Phase 2) · approved 2026-12-18

**Goal:** a family vault for passwords, ID documents, notes and emergency info.
**Promise:** the Aegis server never sees your data or your keys. If our database leaks,
attackers get only encrypted data.

---

## 1. What the server can and cannot see

| Server CAN see | Server can NOT see |
|---|---|
| That you have a vault, who is a member | Item titles, contents, usernames, passwords, file names |
| Number of items, approximate size (padded), last-changed times | Any key that can decrypt them |
| Your public key | Your private key, recovery key, passkey secrets |

## 2. Key hierarchy

```
 Unlock methods (any one opens the vault)
 ┌──────────────────────┐ ┌──────────────────────┐ ┌───────────────────────┐
 │ Passkey + PRF        │ │ Recovery key          │ │ Vault passphrase      │
 │ (fingerprint/face)   │ │ (printed Emergency    │ │ (optional fallback,   │
 │ → HKDF               │ │  Kit, 128-bit) → HKDF │ │  Argon2id 64 MiB)     │
 └─────────┬────────────┘ └──────────┬───────────┘ └──────────┬────────────┘
           └──────── each wraps (AES-256-GCM) ────────────────┘
                                │
                     User Key  (UK, random 256-bit)
                                │ encrypts
                     User private key (X25519)  ── public key stored in clear
                                │ unwraps (ECIES: X25519 + HKDF + AES-GCM)
                     Vault Key (VK, random 256-bit, one per vault)
                                │ wraps
                     Item Key (IK, random 256-bit, one per item / file)
                                │ encrypts
                     Item data (AES-256-GCM)
```

Why this many layers:
- **Several unlock methods, one User Key.** Adding a new phone or resetting the passphrase
  re-wraps one small key; nothing else is re-encrypted.
- **One key per vault.** Sharing a family vault means wrapping its VK to each member's
  public key. Removal revokes access and freezes changes until VK rotation.
- **One key per item.** Lets us later share a single item, and limits the damage of any single key mistake.

## 3. Unlocking

- **Passkey + PRF (preferred).** The WebAuthn PRF extension makes the passkey output a secret
  that never leaves the device. Sign-in and vault unlock become one fingerprint/face gesture.
  The PRF salt is stored per credential and sent in the login options.
- **Fallback.** PRF support varies by platform and authenticator (Windows Hello in particular
  may not support it). Every account therefore also has the **recovery key**, shown once at
  vault setup in a printable Emergency Kit. The user must re-type its last group to confirm
  they saved it. An **optional passphrase** (Argon2id via WASM, m=64 MiB, t=3) can be added for
  devices without PRF.
- **Zero-knowledge has a cost:** if every unlock method is lost, the data is unrecoverable.
  Nobody, including Aegis, can reset it. Family emergency access (§6) softens this.

Keys live only in memory as non-extractable WebCrypto keys, never in localStorage. The vault
auto-locks after 15 minutes idle and on sign-out.
Sign-out in one tab locks the Vault and closes any emergency view in this browser's other tabs.
It also removes a displayed setup kit and a half-typed recovery key, and shows nothing account-specific
until the server says who is signed in. A setup, unlock or passkey prompt that finishes later is dropped.
Locking also cancels an unlock or emergency load still running, so it can't reopen the Vault.
Known limits (chat.md #241): a tab that misses the sign-out message re-checks the session only when
it is next shown. It skips that check if its first session check failed, and it can't notice if
the same account signed in again meanwhile. Suspended and discarded tabs are UNVERIFIED. The idle
lock still applies.

## 4. Encryption format

- **Algorithm:** AES-256-GCM with a 96-bit random IV per encryption.
- **Envelope:** `{ v: 1, iv, ct }`. The version allows future algorithm changes, e.g. post-quantum.
- **AAD (associated data)** binds every ciphertext to its place:
  `aegis/v1/item | vault_id | item_id | version | field`.
  The server can't swap one item's ciphertext into another item or vault, or replay an old
  version under a new number. Decryption fails instead.
- **Files** are encrypted in 1 MiB chunks. Each chunk's AAD includes its index and an "is last"
  flag, so reordering or truncating a file is detected. Each file has its own key, wrapped by the
  vault key and bound to (vault, item, file); the name and type are encrypted separately.
  Decrypted files are downloaded only as `application/octet-stream`, and only PNG/JPEG/WebP/GIF
  are previewed inline, so a stored HTML or SVG file can never run script in the app's origin.
- **Sizes are padded** to buckets (e.g. 1 KiB for items, 64 KiB for files), so length doesn't
  reveal content.
- **Primitives:** browser WebCrypto only (AES-GCM, HKDF-SHA-256, X25519), plus Argon2id
  (`hash-wasm`) for the optional passphrase. No home-made cryptography.

## 5. Family sharing

1. The owner creates an invite. The link carries a one-time secret **after the `#`**, which
   browsers never send to the server.
2. The invitee opens it and signs up or signs in. Their browser sends their public key with
   a MAC computed with that secret.
3. The owner's browser checks the MAC, so a server that swapped in its own public key is caught.
   It then wraps the vault key to the invitee's public key.
4. Members' key fingerprints are pinned on each device. If a member's key ever changes, the app
   warns before sharing anything.

### Membership revocation and recovery

The owner revokes server access first. The same transaction removes the membership,
cancels invitations and freezes changes for everyone. Members can still read.
Already authorized responses and previously copied data cannot be recalled.
The owner can revoke more members during recovery. Leave uses the same freeze
(`backend/app/modules/vault/family.py:109-147`). Both routes are exempt from the
write budget. A stolen session with owner privileges can revoke membership.

The owner's next unlock attempts rotation automatically. Each retained item receives
a new key and version. File keys are rewrapped. Each remaining member receives the
new vault key under their pinned public key. A pin mismatch stops rotation. If it
persists, revoke that member and verify their safety code independently before
re-inviting. The vault can stay frozen indefinitely if the owner cannot return.

A missing or unauthenticated vault name blocks rotation. When no entry can be
authenticated the client refuses deletion and keeps the vault frozen. An empty vault
with an authenticated name can rotate normally (`apps/web/src/lib/crypto/family.ts:154-160,208-224`).

If authentication fails, retry first. Recovery lists unreadable IDs, versions and
affected attachments. Only explicit owner approval permits deleting those entries.
The client rechecks the encrypted snapshot and the server checks the exact partition
under lock. Unfinished uploads are cancelled at rotation and must be uploaded again.
Only successful rotation restores writes. See [the transaction and recovery design](FAMILY-REVOCATION.md),
`apps/web/src/lib/crypto/family.ts:126-222` and `backend/app/modules/vault/family.py:295-354`.

Deploy migration 0013 with old API workers drained. Do not bring back an old writer
while a vault is frozen. Legacy combined removal and rotation requests return 409.

### Additional safeguards
- **Pins:** each member's confirmed public key is stored encrypted with the VK. When re-keying, the
  owner's browser uses the pinned key and refuses to continue if the server reports a different one.
- **Key epochs:** each re-key bumps the vault's epoch, which is bound into every wrapped-VK AAD.
  Each device remembers the highest epoch it has opened and refuses an older one, so the server
  can't hand a member a pre-removal key. Writes made with an old epoch are rejected.
- **Invites** are single-use, expire after 7 days, and are reset by any re-key.
- **Confirmation is automatic** on the owner's next unlock, after the MAC check. A failed check
  cancels the invite, warns the owner, and is audited.
- **Limits:** 5 family vaults per owner, 10 people per vault. Storage counts against the owner's 1 GB.
- **Known limits:**
  - File *contents* keep their file keys on removal (re-wrapped, not re-encrypted), so a removed
    member who saved a file key could still read that file's old ciphertext if they obtained it.
  - Members can edit everything in a family vault; there are no read-only roles yet.
  - The epoch high-water mark is per device: a member's first open on a brand-new device has
    nothing to compare against.

## 6. Emergency access ("break-glass")

- The owner picks a trusted contact (an Aegis user) and a waiting period (default **48 h**).
- **Ahead of time,** the owner's browser wraps the chosen vault's key to the contact's public key.
  The server stores it but **withholds it**.
- **Request:** the contact asks for access. The owner is alerted immediately by email (and phone
  later) and can deny with one tap.
- **Release:** if the owner doesn't deny before the wait ends, the server releases the wrapped
  key, and only the contact can decrypt it.
- **Honest limitation:** the timing is enforced by the server. The server still can't read the
  data, but a compromised server could release it to the contact early.

As built (2f):
- **Scope:** only the owner's *personal* vault, which is never re-keyed, so the wrapped key stays valid.
- **Same proof as family invites:** the contact MACs their public key with the link secret, and the
  owner's browser verifies it before wrapping. The wrapped key's AAD binds (vault, contact, grant).
- **Up to 3 contacts.** The wait is 24 h – 7 days (default 48 h). The owner can deny, even after
  release, which re-locks the grant. Removing a contact ends their access.
- **Read-only:** the contact can only list and download; there are no write routes for them. Each
  open is written to the *owner's* audit log.
- **Alerts:** requests show as a red banner on the owner's dashboard and vault, and in the audit
  log. Email/phone alerts come with the Alerts module (Phase 4).

## 6b. Breach check and vault health (2f)

- **HIBP Pwned Passwords range API (k-anonymity).** The browser sends only the first 5 hex
  characters of SHA-1(password). The API relays them to the isolated scanner, which asks HIBP with
  `Add-Padding: true` and validates the response format. The browser compares the other 35
  characters locally. SHA-1 is HIBP's lookup format only; it is never stored.
- **Health:** weak (strength meter), reused (same password on more than one login), breached, and
  expired or expiring (within 60 days) cards and ID documents. All of this is computed in the
  browser; the server receives only seven numbers (strict schema, no extra fields).
- **Security Score (0–100):** backup passkey 15, vault set up 10, fingerprint unlock 10, emergency
  contact 10, vault health 55. Each part comes with a plain-language tip. Site Scan and Home Net
  will add parts later.

## 7. Item types (v1)

Login (site, username, password, notes) · Secure note · Payment card · ID document (fields + scan)
· Emergency info (blood group, allergies, medicines, doctor, contacts) · File.

Extras:
- **Password generator** that runs entirely in the browser.
- **Breach check:** uses HIBP Pwned Passwords k-anonymity. Only the first 5 characters of a
  password's SHA-1 hash leave the device. The request goes through our scanner worker, so your
  IP is never sent to the third party.
- **Vault health:** counts weak, reused and breached passwords. This feeds the Security Score.

## 8. Server side

- **New tables:**
  - `user_keys` (public key, encrypted private key)
  - `unlock_methods` (type, credential id, salt, KDF params, wrapped UK)
  - `vaults`, `vault_members` (role, wrapped VK)
  - `items` (encrypted blob, version)
  - `files` (chunk refs)
  - `invites`
  - `emergency_grants`
- **Access control:** every route checks vault membership and role. Postgres row-level security
  adds a second wall.
- **Edits:** `version` must equal the current version + 1, which stops two devices silently
  overwriting each other.
- **Storage:** encrypted files go to local disk in development and S3-compatible storage later.
  Limits are 25 MB per file and 1 GB per family to start.
- **Audit log:** every vault action, e.g. "Rohan's phone unlocked the Family vault" or "Item
  shared". It records metadata only.

## 9. Threats specific to the vault

| Threat | Mitigation |
|---|---|
| Database stolen | Only ciphertext and wrapped keys; recovery key 128-bit random; passphrase Argon2id |
| Server swaps a member's public key | Invite secret in URL fragment + MAC; pinned fingerprints |
| Server swaps/replays ciphertext | AAD binding (vault, item, version, field) |
| Server substitutes a wrapped vault key (ECIES doesn't authenticate the sender) | **Open.** Within the accepted "server serves malicious JavaScript" limit today. A fix is designed in `docs/design/KEY-COMMITMENT.md` (PR #74), on hold pending independent specialist review (chat.md #177, #179) |
| XSS steals keys | Non-extractable keys, strict CSP (nonce-based, moved forward from the Phase 0 TODO), no third-party scripts, React escaping |
| **Server serves malicious JavaScript** | The inherent limit of web-based E2EE. In place: a per-request nonce Content-Security-Policy (`apps/web/src/proxy.ts:30-33`). Planned, not implemented: Subresource Integrity, published build hashes (CI today publishes SBOMs only, `.github/workflows/security.yml:383-394`), and later a browser extension or desktop app that ships code independently. These reduce the risk but can't remove it. Tracked as release gate 9 (`docs/RELEASE-READINESS.md`), not accepted for release. We document this openly. |
| Lost device | Revoke its passkey; unlock methods per device; remote session revoke (exists) |
| Rollback (server returns an older vault) | v1: per-item versions in AAD. v2: signed vault manifest with a counter cached on each device |

## 10. How we'll prove it works

- **Known-answer tests** for every primitive, plus **cross-checks**: the browser encrypts, Python
  `cryptography` decrypts, and the reverse.
- **Tamper tests:** flip one bit, swap the AAD, reorder chunks, replay an old version. Each must
  fail to decrypt.
- **Plaintext-leak test:** a test captures every API request during a full vault session and
  asserts that no plaintext appears.
- **Audit before launch:** use the `performing-cryptographic-audit-of-application` skill, then
  `performing-web-application-penetration-test`.

## 11. Build order (Phase 2)

| Step | Deliverable |
|---|---|
| 2a | Crypto library + tests; key setup; recovery-key Emergency Kit; unlock with recovery key ✅ |
| 2b | Passkey PRF unlock (one-gesture sign-in + unlock) ✅ · strict nonce CSP ✅ · optional passphrase (later) |
| 2c | Items: logins, notes, cards, emergency info; password generator; auto-lock ✅ |
| 2d | Encrypted files / ID scans (chunked) ✅ |
| 2e | Family vaults: invites, sharing, member removal + key rotation ✅ |
| 2f | Emergency access; breach check; vault health → Security Score ✅ |

## 12. Decisions for you

1. **Recovery approach:** recovery key (mandatory) + passkey PRF + *optional* passphrase. *(recommended)*
2. **Emergency access wait:** default 48 h, owner can choose 24 h – 7 days.
3. **Limits:** 25 MB per file, 1 GB per family.
