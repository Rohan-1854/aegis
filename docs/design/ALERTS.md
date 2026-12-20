# Alerts (Phase 4)

Tells people about security events straight away, in the app and on their phone, email or Telegram.

## What triggers an alert

| Event | Severity | Who gets it |
|---|---|---|
| Sign-in from a new device (browser + OS not seen in 180 days) | high | account owner |
| Emergency access requested / opened / released | high | vault owner |
| Emergency access is ready | medium | the contact |
| Emergency or family invite blocked by its security check | high | owner |
| Emergency or family invite accepted (finish adding them) | medium | owner |
| Someone left a family vault / you were removed | medium | owner / removed member |
| Fingerprint/face unlock turned on for the Vault | medium | owner |
| A new breached password found in the Vault | high | owner |
| Website: sensitive file exposed / new failing check / grade dropped | high / high–medium / medium | site owner |
| Signed out of other devices | low | owner |

Most rules hang off the audit log (`record()` → `alerts.service.on_audit`), so every audited event
can become an alert in one place. Site Scan, vault health and the worker call `notify()` directly.
Alert failures are caught and logged; they never break the action that caused them.
Repeats are deduplicated (same kind and subject within a window).

## Delivery

- **In-app** (always): the bell in the nav with an unread count, and the /alerts page.
- **Channels** (each with "Urgent only", "Important and urgent" or "Everything"):
  - **Web Push** for desktop and Android browsers, and iPhone once Aegis is added to the Home
    Screen. Implemented directly: RFC 8291 encryption, tested against the RFC test vector, plus
    VAPID (RFC 8292). The payload is end-to-end encrypted to the browser, so the push service
    only relays ciphertext. Subscription endpoints must be on known push services
    (Google, Mozilla, Microsoft, Apple), which prevents SSRF.
  - **Email**: the address is proven with a 10-digit code (15 minutes, 5 attempts). Only a
    channel-bound hash is stored; the plaintext exists in the dedicated worker's memory while it
    retries delivery. A quota-charged request is queued by the API, and the worker issues the code
    and sends it through the notifier. SMTP credentials exist only in the notifier. In development,
    emails are written to the configured outbox directory.
  - **Telegram**: a one-time deep link (`t.me/<bot>?start=<token>`, 15 minutes, private chats
    only) starts a pending binding. Confirm the eight-digit code in the signed-in app
    within ten minutes and five attempts (`backend/tests/test_alerts.py:428-505`). Configure with
    `AEGIS_TELEGRAM_BOT_TOKEN` and `AEGIS_TELEGRAM_BOT_USERNAME`.
- **Outbox:** each notification × channel pair is a row. The worker claims rows atomically and
  retries with exponential backoff (6 attempts). A gone destination (expired subscription, blocked
  bot, refused address) turns the channel off; 10 consecutive failures also turn it off.
- **Worker:** a daemon thread in the API in development (`AEGIS_ALERTS_WORKER`). It delivers
  queued alerts, issues email verification codes, polls Telegram, announces released emergency
  access, and runs **weekly website rescans**. In production, run one dedicated worker process.
- **Notifier boundary:** a separate process owns SMTP, Telegram and VAPID credentials and performs
  provider egress. The API and worker call it over pinned internal TLS with a shared token; the
  notifier has no database or Redis credentials. Provider calls use fixed templates, bounded
  requests and no redirects.

## Privacy

External messages carry only a title, a fixed explanation and a link to the app. They never
include vault contents, item names, other people's names or website contents. Email addresses
and Telegram chat IDs are stored to deliver alerts and are deleted with the channel.

## Not done (yet)

- SMS/WhatsApp (paid providers). Web Push covers phones for free.
- Quiet hours and a daily digest.
