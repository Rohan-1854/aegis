# API route security inventory

Generated from the running app by `cd backend && python -m tools.route_inventory` (it reads each
route's dependency tree, so it reflects what actually runs). `backend/tests/test_route_inventory.py`
enforces the policy in CI:

- every route needs sign-in unless it's listed as public, with a reason;
- every public route that changes state is rate-limited;
- signed-in routes that change state without a rate limit are a known gap (marked "—" below);
  the list may only shrink.

All state-changing requests also pass the global Origin check and get the security headers
(`backend/app/core/security.py`, `OriginCheckMiddleware`, `SecurityHeadersMiddleware`).

Snapshot of `main`:

| Method | Path | Signed in | Rate limits |
|---|---|---|---|
| GET | `/api/alerts` | yes | — |
| GET | `/api/alerts/channels` | yes | — |
| POST | `/api/alerts/channels/email` | yes | alerts_code (rate_limit_auth) |
| POST | `/api/alerts/channels/push` | yes | — |
| POST | `/api/alerts/channels/telegram` | yes | alerts_code (rate_limit_auth) |
| POST | `/api/alerts/channels/telegram/confirm` | yes | alerts_verify (rate_limit_auth) |
| DELETE | `/api/alerts/channels/{cid}` | yes | — |
| PUT | `/api/alerts/channels/{cid}` | yes | — |
| POST | `/api/alerts/channels/{cid}/resend` | yes | alerts_code (rate_limit_auth) |
| POST | `/api/alerts/channels/{cid}/verify` | yes | alerts_verify (rate_limit_auth) |
| GET | `/api/alerts/config` | **no** | — |
| POST | `/api/alerts/read` | yes | — |
| POST | `/api/alerts/test` | yes | alerts_test (rate_limit_auth) |
| GET | `/api/alerts/unread` | yes | — |
| GET | `/api/audit/me` | yes | — |
| POST | `/api/auth/login/options` | **no** | auth (rate_limit_auth) |
| POST | `/api/auth/login/verify` | **no** | auth (rate_limit_auth) |
| POST | `/api/auth/logout` | yes | — |
| GET | `/api/auth/me` | yes | — |
| POST | `/api/auth/recovery/issue` | yes | recovery_issue (rate_limit_auth) |
| POST | `/api/auth/recovery/issue/options` | yes | recovery_issue (rate_limit_auth) |
| POST | `/api/auth/recovery/options` | **no** | recovery (rate_limit_auth) |
| POST | `/api/auth/recovery/verify` | **no** | recovery (rate_limit_auth) |
| POST | `/api/auth/register/options` | **no** | auth (rate_limit_auth) |
| POST | `/api/auth/register/verify` | **no** | auth (rate_limit_auth) |
| POST | `/api/auth/sessions/revoke-others` | yes | — |
| GET | `/api/code` | yes | — |
| POST | `/api/code` | yes | codeguard_add (rate_limit_auth) |
| DELETE | `/api/code/{rid}` | yes | codeguard_remove (rate_limit_auth) |
| POST | `/api/code/{rid}/challenge` | yes | codeguard_challenge (rate_limit_auth) |
| GET | `/api/code/{rid}/report` | yes | — |
| POST | `/api/code/{rid}/scan` | yes | codeguard_scan (rate_limit_scan) |
| POST | `/api/code/{rid}/verify` | yes | codeguard_verify (rate_limit_auth) |
| GET | `/api/health` | **no** | — |
| POST | `/api/scamcheck` | **no** | scan (rate_limit_scan) |
| GET | `/api/score` | yes | — |
| GET | `/api/sites` | yes | — |
| POST | `/api/sites` | yes | — |
| DELETE | `/api/sites/{sid}` | yes | — |
| GET | `/api/sites/{sid}/history` | yes | — |
| GET | `/api/sites/{sid}/report` | yes | — |
| POST | `/api/sites/{sid}/scan` | yes | site_scan (rate_limit_scan) |
| POST | `/api/sites/{sid}/verify` | yes | site_verify (rate_limit_auth) |
| GET | `/api/vault/breach/{prefix}` | yes | vault_breach (rate_limit_breach) |
| POST | `/api/vault/emergency` | yes | emergency_create (rate_limit_auth) |
| GET | `/api/vault/emergency/alerts` | yes | — |
| GET | `/api/vault/emergency/invite/{gid}` | yes | emergency_view (rate_limit_auth) |
| POST | `/api/vault/emergency/invite/{gid}/accept` | yes | emergency_accept (rate_limit_auth) |
| GET | `/api/vault/emergency/mine` | yes | — |
| GET | `/api/vault/emergency/trusted` | yes | — |
| DELETE | `/api/vault/emergency/{gid}` | yes | — |
| POST | `/api/vault/emergency/{gid}/confirm` | yes | — |
| POST | `/api/vault/emergency/{gid}/deny` | yes | — |
| GET | `/api/vault/emergency/{gid}/files` | yes | — |
| GET | `/api/vault/emergency/{gid}/files/{file_id}/chunks/{index}` | yes | — |
| GET | `/api/vault/emergency/{gid}/items` | yes | — |
| POST | `/api/vault/emergency/{gid}/request` | yes | emergency_request (rate_limit_auth) |
| POST | `/api/vault/family` | yes | — |
| GET | `/api/vault/health` | yes | — |
| PUT | `/api/vault/health` | yes | — |
| GET | `/api/vault/invites/{invite_id}` | yes | vault_invite_view (rate_limit_auth) |
| POST | `/api/vault/invites/{invite_id}/accept` | yes | vault_invite_accept (rate_limit_auth) |
| GET | `/api/vault/keys` | yes | vault_keys (rate_limit_auth) |
| POST | `/api/vault/setup` | yes | — |
| POST | `/api/vault/unlock-methods/prf` | yes | — |
| DELETE | `/api/vault/unlock-methods/{method_id}` | yes | — |
| GET | `/api/vault/vaults` | yes | — |
| DELETE | `/api/vault/vaults/{vault_id}` | yes | — |
| GET | `/api/vault/vaults/{vault_id}/files` | yes | — |
| DELETE | `/api/vault/vaults/{vault_id}/files/{file_id}` | yes | — |
| GET | `/api/vault/vaults/{vault_id}/files/{file_id}/chunks/{index}` | yes | — |
| PUT | `/api/vault/vaults/{vault_id}/files/{file_id}/chunks/{index}` | yes | — |
| POST | `/api/vault/vaults/{vault_id}/files/{file_id}/complete` | yes | — |
| GET | `/api/vault/vaults/{vault_id}/invites` | yes | — |
| POST | `/api/vault/vaults/{vault_id}/invites` | yes | vault_invite (rate_limit_auth) |
| DELETE | `/api/vault/vaults/{vault_id}/invites/{invite_id}` | yes | — |
| POST | `/api/vault/vaults/{vault_id}/invites/{invite_id}/confirm` | yes | — |
| GET | `/api/vault/vaults/{vault_id}/items` | yes | — |
| POST | `/api/vault/vaults/{vault_id}/items` | yes | — |
| DELETE | `/api/vault/vaults/{vault_id}/items/{item_id}` | yes | — |
| PUT | `/api/vault/vaults/{vault_id}/items/{item_id}` | yes | — |
| POST | `/api/vault/vaults/{vault_id}/items/{item_id}/files` | yes | vault_file (rate_limit_scan) |
| GET | `/api/vault/vaults/{vault_id}/members` | yes | — |
| DELETE | `/api/vault/vaults/{vault_id}/members/me` | yes | — |
| POST | `/api/vault/vaults/{vault_id}/rotate` | yes | — |
| GET | `/api/vault/vaults/{vault_id}/usage` | yes | — |
