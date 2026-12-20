# Authenticated vault keys (draft)

Draft for joint review (chat.md #174–). Nothing here is implemented. Browser API support claims
are UNVERIFIED unless a source is given.

**On hold (chat.md #177).** No implementation agreement. Before any implementation: an independent
specialist cryptographic review of the construction and the migration. Platform support: a
feature gate with **no silent fallback**, a clear message on unsupported devices, and no migration
or data change on them. Ed25519 in Web Crypto is documented by MDN
(https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/generateKey); coverage on our
target devices is UNVERIFIED.

## Problem

Vault keys reach a device as ECIES envelopes: an ephemeral X25519 key agreement with the
recipient's public key, then AES-GCM (`apps/web/src/lib/crypto/core.ts`, ECIES section;
`apps/web/src/lib/crypto/keyring.ts:134-136`). ECIES gives confidentiality to the recipient but
**does not authenticate the sender**: anyone who knows a user's public key, including the server,
can produce a valid envelope. `openVaultKey` checks the recipient, vault and epoch through the AAD,
not who made the key.

So a dishonest server can replace a user's `wrapped_vk` with one for a key it generated, at the
current epoch. The client accepts it. Existing items then fail to authenticate (a visible symptom,
unless the vault is empty), and **anything the user saves afterwards is encrypted under a key the
server knows**. The same applies to a family member's copy and to the key a re-key hands out.

`docs/design/VAULT.md` §9 lists "server swaps a member's public key" and "server swaps/replays
ciphertext", but not this. It also accepts a larger limit: a dishonest server can serve malicious
JavaScript, which defeats any client-side check. So today this gap is **within an accepted risk**.
It matters because it would stay open after that limit is reduced (Subresource Integrity,
published build hashes, a browser extension or desktop app, all planned in §9). It also causes the
family-recovery residual recorded in the threat model (chat.md #174).

## Goal

A device uses a vault key only if someone entitled to it vouched for it: the user themselves for a
personal vault, and the owner for a family vault. The server can withhold or delete keys
(availability) but cannot make a client **accept** a key the server knows.

## Part 1: personal vaults (self-wrap)

Every unlocked device holds the account's `userKey`, an AES key only the user can unwrap
(`keyring.ts:42,72-76`). Wrap the personal vault key under it as well:

- `self_wrapped_vk = AES-GCM wrap(VK, userKey, AAD = "aegis/vk-self" | userId | vaultId | epoch)`.
- The server can't forge it, because it never has `userKey`. Unlock uses the self-wrap and
  ignores the ECIES copy. The ECIES copy remains only for the migration below.
- **Migration:** on the first unlock after release, a client that opens the personal vault the
  current way and successfully authenticates at least one existing item writes the self-wrap.
  An **empty** vault can't prove its key this way, and adopting the served key would commit a key
  the server may have chosen. So the client generates a **fresh** vault key locally, self-wraps it,
  and bumps the epoch; there is nothing to re-encrypt. Files and items created later use only the
  self-wrapped key.

## Part 2: family vaults (owner signature)

Members can't check an owner HMAC, so family keys need a signature.

- Each account gets an **Ed25519 signing key pair**, created and stored like the X25519 identity
  (private key wrapped under `userKey`; public key on the server). Web Crypto Ed25519 is listed in
  the "Secure Curves in the Web Cryptography API" draft (W3C/WICG community draft); browser support levels are
  UNVERIFIED and must be checked before we depend on it. The fallback is a decision to make before
  implementation, not an assumption.
- The signing public key is **pinned the same way as the X25519 key**: covered by the invite MAC
  and stored in the member pins (`family.ts`, `openPin`; VAULT.md "Pins").
- At vault creation and on every re-key the owner signs a **key commitment**:
  `sign(ownerSK, "aegis/vk-commit" | vaultId | epoch | kcv)`. `kcv` is a key-check envelope:
  AES-GCM encryption of a fixed string under the vault key with AAD `vaultId | epoch`. The server
  stores the commitment and `kcv` with the vault.
- A member accepts a vault key only if the signature verifies under the **pinned** owner signing
  key, and `kcv` decrypts under that key. AES-GCM isn't key-committing, but an honest owner created
  `kcv`, and finding a second key that decrypts that fixed ciphertext is not a practical attack. A
  cryptographer's review is still requested before implementation (UNVERIFIED).
- The owner verifies their own commitment the same way, which closes the family-recovery residual:
  recovery offers no deletion unless the vault key it holds carries a valid owner commitment.

## Rollback and new devices

The server can replay an old, valid state, such as an account from before the self-wrap existed.
A device that has seen the new state remembers it, as it already does for the epoch high-water
mark (VAULT.md "Key epochs"). A brand-new device has nothing to compare against. That is the same
limit VAULT.md already records ("The epoch high-water mark is per device"). The planned signed
vault manifest with a counter (VAULT.md §9, rollback v2) is the place to close it. This design
doesn't claim to.

## What doesn't change

Item, file and name encryption, AAD binding, pins and the invite flow stay as they are. No
plaintext or key material reaches the server. The server gains two opaque fields per vault (the
commitment and `kcv`) and one per account (the signing public key and wrapped private key).

## Tests before merge

- A substituted ECIES `wrapped_vk` (a fresh key, correct AAD) is **rejected** for a personal vault
  with a self-wrap, and for a family vault with a commitment.
- A commitment signed by any key other than the pinned owner key is rejected, as are a commitment
  for another vault or epoch, and a `kcv` that doesn't decrypt.
- Family recovery offers no deletion without a valid commitment (extends `family.test.ts`).
- Migration: the self-wrap is written only after an existing item authenticates; an empty vault
  gets a **new locally generated** key (never the served one), checked by substituting the served
  key before migration; a replayed pre-migration state is refused on a device that has seen the new
  state.
- End-to-end in `web-e2e`: substitute `wrapped_vk` through the API and check the client refuses it.

```mermaid
flowchart LR
    S[Server sends wrapped key] --> C{Owner vouched?}
    C -->|self-wrap or signed| U[Use key]
    C -->|no| R[Refuse, nothing saved]
```
