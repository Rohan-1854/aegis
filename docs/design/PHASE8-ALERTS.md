# Alerts hardening: design proposals (Phase 8.3–8.5)

**Status: draft for Claude review; all limits, schemas and operator access are proposals.**

## 8.3 Email-code issue budgets

The current email channel flow is authenticated: adding an address and resending a code both call `_queue_email_code()` (`backend/app/modules/alerts/routes.py:124-188`). PostgreSQL already serializes and enforces per-channel and normalized-destination hourly quotas plus a per-user daily quota (`backend/migrations/versions/0007_alert_code_worker.sql:58-88`; 3/channel/hour, 3/address/hour, 10/user/day in `routes.py:124-126`). The two endpoints also share the `alerts_code` IP/account request limiter (`routes.py:160, 184-186`; `backend/app/core/security.py:114-130`). There is no global sender quota in the reviewed request function.

Retain the shared alerts_code IP/account limiter for add and resend. Require 8.1 peer attribution before release. Write only HMAC-SHA256 of the normalized destination using an API-only file-mounted secret. During migration count existing plaintext rows until the 24-hour purge runs. For rotation count the previous digest as well through at least 24 hours and the next deployment. Fail closed if either configured file is unavailable.

Trust boundary for migration 0009 (backend/migrations/versions/0009_email_budget.sql:3-36). PostgreSQL cannot independently bind the supplied HMAC to the channel address. The API also supplies the global ceiling. A compromised API could bypass those two dimensions. The database independently enforces the account and channel ceilings.

Proposed policy default is 100 accepted issuances per rolling hour globally, configurable independently of provider limits. Serialize the global check before narrower quotas and charge all dimensions in the same transaction as queue insertion. Rollback charges nothing. Resends count again. Worker retries of the same code do not. Recovery uses an offline code. Post-recovery email is an external alert under 8.5, never a recovery credential.

## 8.4 Telegram activation confirmation

Currently, a signed-in account receives a one-time `t.me` deep link; the worker handles `/start <token>` and directly inserts or verifies the Telegram channel (`backend/app/modules/alerts/routes.py:227-240`; `backend/app/modules/alerts/worker.py:223-253`; `backend/migrations/versions/0007_alert_code_worker.sql:207-230`). The code does not record an audit event for activation; the threat-model row also marks this as proposed (`docs/threat-model/THREAT_MODEL.md:120`).

Proposal: `/start` creates or advances a short-lived pending binding for the initiating account and the private chat. The bot sends a short-lived, attempt-limited confirmation code to that chat. The user enters it in the signed-in Aegis app; only that authenticated endpoint may atomically consume the pending code and activate the channel. Activation records an audit event containing the event type only (no deep-link token, confirmation code or chat ID), then notifies any previously verified channels. Repeated, expired, mismatched, replayed or group-chat attempts must not create an active channel. A new binding attempt invalidates the previous pending challenge for that account.

The Telegram start parameter is a bearer value passed to the bot in a `/start` message, is limited by Telegram to 64 characters, and permits base64url characters ([Telegram Bot Features](https://core.telegram.org/bots/features/#deep-linking)). Thus the deep-link token is still secret material: store only its digest, keep it out of logs/audit/UI after issue, and make it single-use. A code sent to Telegram and typed into the already signed-in app proves access to both the intended chat and the active Aegis session; it is not proof of account identity on its own.

Accept only chat.type == "private". Give the worker EXECUTE only on the pending transition for binding, revoke the old activation path and keep pending rows separate from alert_channels. Consume the link once and store a keyed digest of a random eight-digit code for ten minutes. Advance the offset on every update including failed inserts. On failure send /start again with a fresh link if necessary.

Only the API may consume. Lock the pending row for the session account and persist each wrong attempt even on rejection. Invalidate on the fifth failure. On success consume, activate, audit and queue notices for the prior verified channels in one transaction. Deliver after commit using only “A Telegram alert channel was added to your account” and the normal timestamp.

## 8.5 External alert rate and failed-delivery visibility

`notify()` creates in-app notifications and the database fans out eligible copies to external channels (`backend/app/modules/alerts/service.py:152-174`; PostgreSQL fanout in `backend/migrations/versions/0006_alert_policies.sql`). Existing per-notification deduplication is not a per-user send budget. `AlertDelivery` already has terminal `failed`, attempt count and an error field (`backend/app/modules/alerts/models.py:44-55`); `process_pending()` retries up to `MAX_ATTEMPTS` (6) then marks the row failed, and separately disables a channel after `MAX_FAILS` (10) consecutive failures (`backend/app/modules/alerts/service.py:27-28, 203-244`). The user can see their channel state, but no operator dead-letter view is established by these paths.

Proposed default is 60 external rows per user per rolling hour across all channel kinds. Serialize fanout by user in the enqueue transaction. Deduplicate first, count each newly queued external row once regardless of delivery outcome, and exclude retries. Preserve the in-app event and increment the user's visible suppression counter for each omitted row. Test races at the last slot and channel deletion during the window.

Exempt only the server-generated account-recovered notice from the per-user fanout cap. Never let request data select the exemption. Exempt rows do not consume ordinary slots. At full quota test that the recovery notice queues and reaches each verified channel while the next ordinary event remains suppressed. Verify that an ordinary event with identical display text cannot bypass the cap.

Map errors in code to provider_rejected, provider_unavailable, invalid_destination, timeout or other before persistence. Never store raw provider text. Keep failing or disabled status visible to the channel owner. Operators run python -m tools.alert_deadletters under the migrator role. Output terminal failure counts only, grouped by UTC day, channel kind and category. No HTTP admin endpoint, identifiers, destinations or message content. Test aggregate output with sensitive fixture values.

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
