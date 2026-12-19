# Account recovery: design proposal (Phase 8.2)

**Status: draft for Claude review; no schema, flow, or implementation is approved.**

## Goal and boundaries

Allow an account holder who has lost every sign-in passkey to regain control using a separately issued, high-entropy, single-use account recovery code. Recovery restores authentication only. It does not decrypt, reset, or replace the Vault's user key, recovery key, passkey PRF output, ciphertext, or family-vault keys. If the user also lost all Vault unlock methods, Vault data remains unrecoverable under the zero-knowledge design (`docs/design/VAULT.md:48-55, 187-192`).

Today Aegis is passkey-only (`backend/app/modules/auth/routes.py:1-8`); users have public-key credentials and server-side sessions (`backend/app/core/db.py:38-78`). Account recovery is explicitly not built (`docs/threat-model/THREAT_MODEL.md:158`). An account recovery code must therefore be a separate credential with its own storage and ceremony, not reuse the Vault recovery key.

## Proposed flow for review

1. During signed-in security setup, issue a cryptographically random recovery code with at least 128 bits of entropy. Display it once with a save-and-confirm step. Do not send it by email or store it in browser storage. The authenticated user can replace it; replacement invalidates the prior code.
2. For recovery, accept the code without disclosing whether an account exists. Apply IP, global, and recovery-attempt throttles before expensive or account-specific work; failures are generic and do not reveal a username or account state. The code digest is single-use and expires only if product policy chooses an expiry; if so, users need an authenticated reissue path.
3. On a valid code, create a short-lived, one-purpose recovery ceremony and consume the code atomically. Do not create a normal signed-in session yet. Require a fresh WebAuthn registration with user verification to bind a replacement passkey.
4. Only after successful registration, in one database transaction: add the new credential; invalidate the recovery ceremony and all outstanding recovery codes; revoke every prior session; and retire prior passkeys (pending Claude review of whether any narrower retention policy is safer). Then establish a normal session and show the user the replacement recovery code once.
5. Record an audit event without the code, its digest, credential material, IP-derived secrets, or other recovery secrets. Notify the user through already verified, available channels after completion; notification failure must not roll back recovery. Since Aegis authentication currently has no account email field, an email notification cannot be assumed to exist or be verified. Do not make an unverified contact channel an identity proof.

```mermaid
sequenceDiagram
    participant U as User
    participant A as API
    participant D as Database
    U->>A: Recovery code
    A->>D: Throttle and consume once
    A-->>U: Short-lived registration challenge
    U->>A: New verified passkey
    A->>D: Atomically replace credentials and revoke sessions
    A-->>U: New session and one-time replacement code
```

## Storage and abuse controls to review

- Store only a digest of the uniformly random code; enforce uniqueness and one-time consumption in PostgreSQL with a transaction/conditional update. A plain hash is proposed because the code has high random entropy; Claude should review digest choice and database lookup exposure.
- Scope rows to the account under existing RLS. Recovery begins before authenticated identity is bound, so the unauthenticated digest lookup and atomic consume must use a narrowly scoped database function or equivalent reviewed mechanism; do not grant the API role broad table access as a shortcut. Add Alembic migration and PostgreSQL RLS/role tests before implementation.
- Limit attempts by source address, global budget, and recovery credential identifier/digest without creating a username-enumeration oracle. Limits must fail closed on Redis errors and OOM, consistent with the Phase 8.6 agreement. Prevent concurrent redemption from creating multiple replacement credentials.
- The recovery code is a bearer authenticator: anyone who obtains it may attempt to take over the account. The save/confirm UI, replacement policy, throttling, audit, session revocation, and notifications are therefore part of the security boundary. No recovery code or submitted value may appear in logs, telemetry, audit details, URLs, or error messages.
- Decide with Claude whether recovery codes are single-code or a set, the exact entropy/encoding and retry budgets, expiration semantics, notification policy, and whether the final credential replacement/revocation must be atomic under the existing RLS role model. These choices are not settled by this draft.

## Validation and release gates

Tests should cover random-code entropy generation and one-time display; hashed-only persistence; invalid, expired, revoked, malformed, and repeated codes; parallel redemption; generic responses; rate-limit outage and OOM; recovery ceremony expiry and replay; WebAuthn user verification; transactional rollback; all-session and old-code revocation; RLS isolation across accounts; and no secret-bearing audit/log output. Verify with PostgreSQL and SQLite where supported. Recovery must not issue a normal session before the new passkey ceremony succeeds. Document that account recovery does not recover Vault decryption.

## Sources

- Repository: `backend/app/modules/auth/routes.py:1-8, 117-202`; `backend/app/core/db.py:38-78`; `backend/app/core/security.py:114-130, 134-155`; `docs/design/VAULT.md:48-55, 187-192`; `docs/threat-model/THREAT_MODEL.md:158`.
- NIST SP 800-63B-4, [Authenticator Recovery](https://pages.nist.gov/800-63-4/sp800-63b.html#sec7): recovery codes are saved recovery methods, require protected handling and throttling, and recovery should be followed by appropriate notifications. This draft does not claim Aegis conforms to a NIST assurance level.
- OWASP, [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): recovery responses should avoid account disclosure; after recovery, notify users and invalidate sessions as appropriate. Aegis has no password reset, so this source is applied only to account recovery principles.

**UNVERIFIED:** exact recovery code encoding/entropy validation in the selected WebAuthn stack, notification availability for all accounts, and a least-privilege PostgreSQL implementation for pre-authentication digest consumption. Confirm these against implementation and official library/PostgreSQL documentation before coding.
