# Account recovery: design proposal (Phase 8.2)

**Status** Implementation under review. Real-device testing remains UNVERIFIED.

## Goal and boundaries

Allow an account holder who has lost every sign-in passkey to regain control using a separately issued, high-entropy, single-use account recovery code. Recovery restores authentication only. It does not decrypt, reset, or replace the Vault's user key, recovery key, passkey PRF output, ciphertext, or family-vault keys. If the user also lost all Vault unlock methods, Vault data remains unrecoverable under the zero-knowledge design (`docs/design/VAULT.md:48-55, 187-192`).

Before migration 0012 Aegis was passkey-only (`backend/app/modules/auth/routes.py:1-8`); users have public-key credentials and server-side sessions (`backend/app/core/db.py:38-78`). The baseline threat model marked recovery as missing (`docs/threat-model/THREAT_MODEL.md:158`). An account recovery code must therefore be a separate credential with its own storage and ceremony, not reuse the Vault recovery key.

## Issuance and recovery

Require a fresh, user-verified assertion from an existing passkey for every issue or reissue.
Bind the single-use challenge to the current session and a separate purpose. Verify it in the
request that changes the code. Queue a generic change notice for all verified channels in the
same transaction. If the normal external budget would suppress a copy, roll back issuance.
Only completed recovery bypasses that cap.

[NIST SP 800-63B-4 §4.2.1.1](https://pages.nist.gov/800-63-4/sp800-63b.html)
specifically requires notification on replacement of saved recovery codes. Sections 4.1.2.1
(binding an additional authenticator) and 4.6 (notifications) inform the fresh assertion and
independent notice policy. Fresh verification on every issue is an Aegis design choice.

The global budget of 100 requests per limiter window is shared by recovery options and
verification, with five attempts per ceremony and the authentication IP limit. Distributed
traffic can temporarily exhaust this budget. The code remains valid until replaced or consumed.
See `backend/app/modules/auth/recovery.py:52-74` and `backend/app/core/config.py:60-85`.

1. Issue one random 128-bit code in signed-in settings. Encode as 26 grouped Crockford base32 characters. Uppercase and strip spaces and hyphens, reject noncanonical encodings and hash decoded bytes with SHA-256. Display once with save and confirmation. Store only the unique digest. No scheduled expiry. Authenticated reissue invalidates the prior code and reservation. Never email or save the code in browser storage.
2. Apply fail-closed IP and global budgets before lookup and a per-ceremony budget on challenge use (8.1 and 8.6). Return generic failures. Exclude codes, digests and credential material from URLs, logs, telemetry and audit details.
3. Bind a server-generated ceremony ID to a fresh WebAuthn registration challenge. Reserve the matching unconsumed digest with a conditional update only when unreserved or expired. Set reserved_ceremony_id and reserved_until using database time plus ten minutes. Cancellation leaves the code reusable after expiry. Grant no session.
4. After verifying the challenge, origin, RP and user verification, atomically consume the digest only if its reservation still matches and is live. In that transaction retire all old passkeys, add the replacement, revoke all sessions, invalidate outstanding ceremonies, rotate the recovery digest and record a minimal audit event. Roll back everything on failure. Only after commit establish a fresh session and display the replacement code once.
5. Send a generic account-recovered notice after commit to every previously verified external channel (push, Telegram and email). Delivery failure cannot undo recovery. Email here is only an alert. No cancellation window in v1. Accepted risk is full takeover by a code thief even when no notification channel exists.
6. Recovery also deletes the retired passkeys' Vault key wraps. The success screen must explain that the new passkey lacks a Vault key wrap. Unlock with the separate Vault recovery key and then enrol the new passkey's PRF.

```mermaid
sequenceDiagram
    participant U as User
    participant A as API
    participant D as Database
    U->>A: Recovery code
    A->>D: Throttle and reserve for ten minutes
    A-->>U: Short-lived registration challenge
    U->>A: New verified passkey
    A->>D: Consume reservation, replace credentials and revoke sessions
    A-->>U: New session and one-time replacement code
```

## Storage and abuse controls to review

Use SECURITY DEFINER functions owned by the dedicated NOLOGIN role aegis_recovery_owner (backend/migrations/versions/0012_account_recovery.sql:1-70). Use aegis_reserve_recovery(digest, ceremony) and aegis_consume_recovery(digest, ceremony, ...) for pre-auth access. Return only success and user ID. Derive identity from the matched row. Pin search_path to pg_catalog and pg_temp last, qualify objects, revoke PUBLIC execution and grant EXECUTE only to aegis_api within the migration transaction. No API table grants. Test actual RLS policies including owner restrictions and verify a stale finish cannot consume a newer reservation or a reissued code. See [PostgreSQL secure function guidance](https://www.postgresql.org/docs/current/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY).

## Validation and release gates

Tests should cover random-code entropy generation and one-time display; hashed-only persistence; invalid, revoked, malformed, and repeated codes; parallel redemption; generic responses; rate-limit outage and OOM; recovery ceremony expiry and replay; WebAuthn user verification; transactional rollback; all-session and old-code revocation; RLS isolation across accounts; and no secret-bearing audit/log output. Verify with PostgreSQL and SQLite where supported. Recovery must not issue a normal session before the new passkey ceremony succeeds. Document that account recovery does not recover Vault decryption.

## Sources

- Repository: `backend/app/modules/auth/routes.py:1-8, 117-202`; `backend/app/core/db.py:38-78`; `backend/app/core/security.py:114-130, 134-155`; `docs/design/VAULT.md:48-55, 187-192`; `docs/threat-model/THREAT_MODEL.md:158`.
- NIST SP 800-63B-4, [Authenticator Recovery](https://pages.nist.gov/800-63-4/sp800-63b.html#sec7): recovery codes are saved recovery methods, require protected handling and throttling, and recovery should be followed by appropriate notifications. This draft does not claim Aegis conforms to a NIST assurance level.
- OWASP, [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): recovery responses should avoid account disclosure; after recovery, notify users and invalidate sessions as appropriate. Aegis has no password reset, so this source is applied only to account recovery principles.

**UNVERIFIED:** real-device passkey behavior and external provider delivery.
