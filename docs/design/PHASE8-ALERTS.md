# Alerts hardening: design proposals (Phase 8.3–8.5)

**Status: draft for Claude review; all limits, schemas and operator access are proposals.**

## 8.3 Email-code issue budgets

The current email channel flow is authenticated: adding an address and resending a code both call `_queue_email_code()` (`backend/app/modules/alerts/routes.py:124-188`). PostgreSQL already serializes and enforces per-channel and normalized-destination hourly quotas plus a per-user daily quota (`backend/migrations/versions/0007_alert_code_worker.sql:58-88`; 3/channel/hour, 3/address/hour, 10/user/day in `routes.py:124-126`). The two endpoints also share the `alerts_code` IP/account request limiter (`routes.py:160, 184-186`; `backend/app/core/security.py:114-130`). There is no global sender quota in the reviewed request function.

Proposal: retain the database-atomic account and destination quotas; add an explicit global issuance ceiling, charged when an issuance request is accepted, so multiple accounts cannot collectively fill the worker queue or exhaust the provider. Keep a distinct per-IP budget for email initial/resend/recovery requests, or demonstrate that the existing shared `alerts_code` limiter is sufficient; do not count a client-supplied forwarding address. Phase 8.1 ingress must provide a trustworthy peer address before production per-IP attribution can distinguish browsers. Do not persist raw IPs just to meter them.

The Phase 8.2 draft uses an offline, one-time account recovery code and does not send recovery email. Therefore the recovery-email budget does not apply to that design. If an email-based recovery channel is later proposed, include it in account, destination, IP, global and code-attempt budgets before implementing that channel. Do not treat an Alerts email address as an account-authentication factor.

Review questions: whether the existing `alerts_code` bucket is adequate for the per-IP dimension; whether destination quota keys should remain normalized addresses in `address_key` (retained for 24 hours after channel deletion) or use a keyed digest; what bounded global window reflects provider capacity; and how worker retries interact with an accepted issuance quota. Do not choose numeric global values without provider limits or deployment measurements.

## 8.4 Telegram activation confirmation

Currently, a signed-in account receives a one-time `t.me` deep link; the worker handles `/start <token>` and directly inserts or verifies the Telegram channel (`backend/app/modules/alerts/routes.py:227-240`; `backend/app/modules/alerts/worker.py:223-253`; `backend/migrations/versions/0007_alert_code_worker.sql:207-230`). The code does not record an audit event for activation; the threat-model row also marks this as proposed (`docs/threat-model/THREAT_MODEL.md:120`).

Proposal: `/start` creates or advances a short-lived pending binding for the initiating account and the private chat. The bot sends a short-lived, attempt-limited confirmation code to that chat. The user enters it in the signed-in Aegis app; only that authenticated endpoint may atomically consume the pending code and activate the channel. Activation records an audit event containing the event type only (no deep-link token, confirmation code or chat ID), then notifies any previously verified channels. Repeated, expired, mismatched, replayed or group-chat attempts must not create an active channel. A new binding attempt invalidates the previous pending challenge for that account.

The Telegram start parameter is a bearer value passed to the bot in a `/start` message, is limited by Telegram to 64 characters, and permits base64url characters ([Telegram Bot Features](https://core.telegram.org/bots/features/#deep-linking)). Thus the deep-link token is still secret material: store only its digest, keep it out of logs/audit/UI after issue, and make it single-use. A code sent to Telegram and typed into the already signed-in app proves access to both the intended chat and the active Aegis session; it is not proof of account identity on its own.

Schema/API proposal: separate pending-binding state from active `alert_channels`, with a narrow database function for worker `/start` transition and a separate authenticated, atomic code-consume/activation function. Do not let the worker create an active channel directly. Claude should review the transaction, retry/update offset behavior, RLS grants, code length/attempt policy and whether prior-channel notifications can leak binding metadata.

## 8.5 External alert rate and failed-delivery visibility

`notify()` creates in-app notifications and the database fans out eligible copies to external channels (`backend/app/modules/alerts/service.py:152-174`; PostgreSQL fanout in `backend/migrations/versions/0006_alert_policies.sql`). Existing per-notification deduplication is not a per-user send budget. `AlertDelivery` already has terminal `failed`, attempt count and an error field (`backend/app/modules/alerts/models.py:44-55`); `process_pending()` retries up to `MAX_ATTEMPTS` (6) then marks the row failed, and separately disables a channel after `MAX_FAILS` (10) consecutive failures (`backend/app/modules/alerts/service.py:27-28, 203-244`). The user can see their channel state, but no operator dead-letter view is established by these paths.

Proposal: enforce a configurable per-user cap on external delivery fanout, in the same atomic database boundary that queues delivery rows. Keep the in-app notification regardless of external cap or provider health. Count queued external attempts (not just successful deliveries), define whether channel type has its own sub-budget, and expose a non-secret suppression counter. Retain only bounded metadata for exhausted deliveries: stable failure category, attempts, timestamps, channel kind and an opaque delivery reference. Do not expose notification bodies, email addresses, Telegram chat IDs, push endpoints, credentials or raw provider errors.

Operator visibility is unresolved: no operator identity or admin surface is evidenced in the reviewed Alerts routes. Do not expose dead-letter rows through ordinary user endpoints. Claude should review a least-privilege operational surface (or aggregate metrics only) and the sanitized failure-category mapping before implementation. User-facing channel status should explain disabled or failing delivery without exposing provider response bodies.

## Validation gates

- Email issuance: concurrent transactions cannot exceed any budget; add/resend share the intended dimensions; queue failures do not send; quota state does not expose other accounts; real ingress attribution is covered by the 8.1 deployment tests.
- Telegram: only private `/start` creates a pending state; pending is never returned as verified; code entry requires the same signed-in account; races and replay consume at most once; audit excludes secrets and chat IDs; prior-channel notification occurs after commit.
- Alert fanout: in-app events remain even when external budgets are full; concurrent fanout stays under the cap; repeated deduplicated events do not consume extra budget; terminal failures remain visible only to the approved operator surface with no message/recipient content.

## Sources

- Repository: `backend/app/modules/alerts/routes.py:124-188, 195-240`; `backend/app/modules/alerts/worker.py:223-253`; `backend/app/modules/alerts/models.py:44-55, 59-90`; `backend/app/modules/alerts/service.py:27-28, 152-174, 203-244`; `backend/app/core/security.py:114-130`; `backend/migrations/versions/0006_alert_policies.sql`; `backend/migrations/versions/0007_alert_code_worker.sql:58-88, 207-230`; `docs/threat-model/THREAT_MODEL.md:120, 124`.
- Telegram, [Bot Features: Deep Linking](https://core.telegram.org/bots/features/#deep-linking): start parameter alphabet, delivery in `/start`, and length bound.
- OWASP, [Email Validation and Verification Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_Cheat_Sheet.html): rate limiting and monitoring verification workflows; email should not be treated as a strong authentication factor.
- OWASP, [Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html): avoid logging credentials and sensitive personal data; sanitize and limit logged input.

**UNVERIFIED:** provider-specific email sending quotas; a production operator identity or authorized dead-letter interface; and whether any account-recovery email path exists outside this repository. The reviewed Phase 8.2 proposal does not include email recovery.
