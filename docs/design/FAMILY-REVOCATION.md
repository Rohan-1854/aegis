# Family vault revocation and recovery

Draft for joint review. The approach was agreed in chat.md #163–164. Endpoint changes,
migration behaviour and concurrency guarantees below are proposed and UNVERIFIED.

## Guarantee and limits

Today removal requires every item version and completed file in the rotation request
(`backend/app/modules/vault/family.py:268-317`). The client prepares that request before
changing membership (`apps/web/src/lib/vault/family.ts:48-56`). Separate the access decision
from key rotation. Once revocation commits, no subsequent authorization may serve that member
family data or accept a write. Already authorized responses, previous keys and local copies
cannot be recalled. Existing members can still read while writes are frozen.

## Transaction and authorization

1. Add owner-only `DELETE /api/vault/vaults/{vault_id}/members/{user_id}` after the static
   `/members/me` route. Require an authenticated session and origin checks. Exempt both
   revocation and leave from the write budget as containment actions. Pin all six
   exemptions in `backend/tests/test_route_inventory.py:61` and update ROUTES.md.
   Reject personal vaults, self-removal, removal of the owner and a target
   outside this vault. Allow additional removals during a freeze. Return 204 after commit.
2. Lock the vault before its membership, invitations, items and files in that order.
   Re-read the caller and target under lock, bypassing ORM identity caches. Delete the
   target membership, set `needs_rotation`, invalidate all invitations and commit together.
   On failure roll back all changes. Record the owner, vault and removed account IDs and
   outcome without secrets or content. A repeated removal returns 404. Reload the roster
   after an ambiguous network failure. Never restore membership as a retry.
3. Apply the same transaction to voluntary leave. Replace the current member-first ordering
   in `backend/migrations/versions/0004_vault_policies.sql:106-114` through a new migration.
   Serialize confirmation and acceptance on the same vault lock. For invite IDs resolve a
   candidate vault, lock it, then re-read the invite. An absent or invalidated invite is
   unavailable. Always cancel pending and accepted invites on revocation.
4. Ordinary reads check current membership in the request transaction without a row
   lock. Already authorized reads can finish. Mutations require an exclusive vault lock,
   followed by a fresh membership and role check in the same transaction. Implement a
   narrowly granted PostgreSQL gate for members that cannot directly lock vault rows
   under RLS. Follow the fixed search path, explicit schema, revoked PUBLIC execution
   and runtime-role grants in `0004_vault_policies.sql:106,276-278`. Never trust a caller
   ID argument. Test with the runtime role. Serialize SQLite development transactions
   with BEGIN IMMEDIATE before protected mutations. Lock multiple vaults by ascending ID.
   The account vault listing filters by current membership.
5. While frozen return 409 for ordinary writes even from the owner. Reject legacy rotation
   requests carrying a removal ID with an upgrade message. Only owner rotation, explicit
   revocation and voluntary leave can change the frozen family. Keep the owner’s normal
   whole-vault deletion flow disabled during recovery. A stale client may never unfreeze
   the vault or commit pre-removal data. Verify activation against the current epoch,
   exact roster and complete snapshot under lock. Only successful rotation clears the flag.
   Require current membership and epoch for every mutation after rotation as well.
6. Drain old API workers before enabling this flow. Mixed versions are unsupported.
   Existing frozen families must invalidate outstanding invites during migration.
   Keep freezes on rollback and refuse downgrade to a writer that ignores the flag.

## Endpoint and test inventory

Paths below are relative to `/api/vault`. V means `/vaults/{vault_id}`, I means
`V/items/{item_id}`, F means `V/files/{file_id}`. Expand every method in the table
into a test with otherwise valid input. After revocation each scoped method must return
403 or 404 for the removed account, including routes that normally return 409 while
frozen. Verify no response data, persisted change or storage side effect leaks through.
Sources are under `backend/app/modules/vault`.

| Methods and paths | Remaining members while frozen | Source |
| --- | --- | --- |
| GET /vaults | Only current memberships and own wrapped keys. Revoked account gets 200 with this vault absent. | routes.py:129-162 |
| GET V/members, GET V/items, GET V/usage, GET V/files, GET F/chunks/{index} | Normal authorized reads, no implicit cleanup | family.py:90-107, routes.py:164-169,266-280,361-374 |
| POST V/items, PUT I, DELETE I | Frozen | routes.py:170-227 |
| POST I/files, PUT F/chunks/{index}, POST F/complete, DELETE F | Frozen, including pending uploads | routes.py:281-385 |
| POST and GET V/invites, DELETE V/invites/{invite_id}, POST V/invites/{invite_id}/confirm | Owner may list the empty set. All writes frozen. | family.py:128-219 |
| GET /invites/{invite_id}, POST /invites/{invite_id}/accept | Invalidated links return 404 for everyone | family.py:221-255 |
| DELETE V/members/me, DELETE V/members/{user_id} | Leave and owner revocation still allowed | family.py:109-124 and new route |
| POST V/rotate, DELETE V | Owner recovery only, whole-vault deletion frozen | family.py:69-89,268-317 |

Account routes GET /keys, POST /setup, POST /unlock-methods/prf, DELETE
/unlock-methods/{method_id} and POST /family are account-specific. Test that removal
does not affect independent personal access or return revoked family envelopes
(`routes.py:48-128`, `family.py:47-68`). Emergency access is personal only
(`emergency.py:3,94`). No shared-family exception through those routes.

For chunks, read bounded request bytes before locking. Recheck authorization and upload
state under lock before storing bytes. Never hold the lock during network upload. A read
must acquire its bytes while authorized. Do not purge incomplete uploads on read.
Release locks before returning buffered data. Clean up abandoned storage only after
commit with idempotent retries and no deletion of referenced files.

## Client recovery

- Replace the single removal action in `apps/web/src/components/vault/FamilyPanel.tsx:84-98`
  with confirmation naming the person and vault. Revoke first. Refresh state, show the
  distinction between access revoked and rotation pending, and disable writes throughout
  the app, including Home Net. Show “This vault is locked for changes until the owner
  finishes rotating its keys. The owner must open Aegis to finish securing this vault.”
  This can last indefinitely. Never report completed rotation on a failed request.
- On owner unlock or retry, fetch a fresh snapshot and rotate automatically if every
  required key and authenticated item is readable. Keep the existing pinned-member key
  checks. Never automatically delete data. Authenticated opaque item bytes survive without
  parsing, including newer formats (PR #69, `apps/web/src/lib/crypto/family.ts:162-176`).
- If local authentication or key unwrap fails, keep the freeze. List each affected
  item ID, version and attached file IDs, plus each independently unreadable file key.
  Distinguish unfinished uploads. No server flag may populate this list. Network errors,
  unavailable crypto services, unknown formats and roster pin failures never offer data
  deletion. Offer reload and retry first. A persistent pin mismatch keeps the vault
  frozen. Never accept a changed key or skip the check. The owner may revoke that member
  and must verify their key out of band before re-inviting. Record the risk of a false
  mismatch inducing unnecessary removal in the threat model.
- Only after explicit owner confirmation submit an optional deletion manifest alongside
  the normal rotation. Bind it to the selected vault, current epoch, item IDs and versions,
  and attachment IDs, parent IDs and completion state. Use a separate explicit list for
  unreadable complete files whose parent survives. List unfinished uploads separately.
  Rotation automatically cancels them as today (`family.py:309-311`). Inform the owner
  that the uploader must start again. Exclude those uploads from the deletion manifest.
  A new snapshot or changed selection invalidates confirmation.
  Never send plaintext, keys or rendered titles in the manifest.
- Under the same lock, require retained and dropped IDs to form disjoint exact partitions
  of current items and completed files. Reject duplicates, wrong parents, cross-vault references,
  changed versions, changed upload state, missing attachments and stale membership or
  epoch. Never infer deletion from absence. Any discrepancy returns 409 and rolls back.
  Commit the approved deletions, replacement envelopes, epoch increment and unfreeze
  together. Log counts and outcome only. Server-side enforcement cannot establish that a
  client genuinely failed to decrypt. Existing owner authority and honest server-side
  access control remain assumptions.

## Merge gates

- Matrix above on SQLite and PostgreSQL runtime roles, including two unrelated vaults,
  concurrent leave, revoke, confirmation, item update, chunk upload and rotation in both
  lock orders. Use deterministic barriers and bounded timeouts. Check no stale writes,
  no old-key envelopes after rotation and no lock inversion. A remaining member's stale
  epoch N item creation after rotation to N+1 must return 409. Test that removal and
  leave work when budgets are exhausted or Redis is unavailable.
- Add tests alongside `backend/tests/test_vault_family.py:122-203` and
  `backend/tests/test_runtime_roles.py:463,593`. Test interrupted recovery, omitted and
  forged manifest entries, invalid file keys, wrong owner, rollback and storage cleanup.
- Extend `apps/web/src/lib/crypto/family.e2e.test.ts` to cover removal before rotation
  failure and automatic retry on the owner's next unlock. A failed retry must keep the
  freeze and list the exact unreadable entries. Client tests also cover frozen controls,
  retry on unlock, declined deletion, exact confirmation, stale snapshots, valid opaque
  item preservation, new-key round trip and independent personal access. No browser runs.
- Update VAULT.md, route inventory and the threat model in the implementation PR. Close
  the open risk only after evidence on both storage backends and the client. Real-device
  and browser behaviour remain UNVERIFIED.
