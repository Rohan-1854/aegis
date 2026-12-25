# Vault

An end-to-end encrypted place for passwords, cards, notes, emergency info, ID documents and files.
Your browser encrypts item contents before upload. The server still sees metadata such as
item IDs, versions and timestamps.

- **Unlock:** fingerprint or face (passkey), or your recovery key. Auto-locks after inactivity, and when you sign
  out in any tab of the same browser.
- **New passkey?** Unlock once with your recovery key and keep "Also set up fingerprint / face unlock"
  ticked. Removing a passkey from your account, or recovering your account, also stops the old one
  opening the Vault.
- **Recovery key:** printed in your Emergency Kit at setup. If you lose every passkey *and* the
  recovery key, nobody (including us) can open the vault.
- **Files:** up to 25 MB each, 1 GB per family, encrypted before upload.
- **Family vaults** have room for 10 people including the owner. Open invitations reserve places.
- **Emergency access:** pick trusted contacts and a waiting time (1–7 days). If they request
  access you get an alert and can deny it; otherwise they get read-only access after the wait.
  Honest limit: the waiting time is enforced by the server.
- **Health:** flags weak, reused and breached passwords and expiring cards/IDs. Breach checks send
  only a 5-character fragment of a password fingerprint, never the password.

## When someone leaves or is removed

The owner can choose **Remove** next to a person in the family vault. Once the server
confirms removal, that person loses access. Copies and previously downloaded file keys
can still work offline. Leaving or removal cancels invitations and pauses changes for
everyone. Remaining members can still read the vault.

The owner should unlock the vault to finish rotating its keys. Unfinished uploads must
be started again after rotation. If the vault stays frozen, select **Retry key rotation**.
If Aegis lists unreadable items or files, check the list carefully. Deleting the listed
data is permanent. Choose **Keep frozen** if you are unsure. When nothing can be
authenticated, Aegis leaves the vault frozen and does not offer deletion.

See the [Vault design](../docs/design/VAULT.md#membership-revocation-and-recovery)
and the [recovery rules](../docs/design/FAMILY-REVOCATION.md).
