# Vault

An end-to-end encrypted place for passwords, cards, notes, emergency info, ID documents and files.
Everything is encrypted in your browser; the server only ever stores scrambled data.

- **Unlock:** fingerprint or face (passkey), or your recovery key. Auto-locks after inactivity.
- **Recovery key:** printed in your Emergency Kit at setup. If you lose every passkey *and* the
  recovery key, nobody (including us) can open the vault.
- **Files:** up to 25 MB each, 1 GB per family, encrypted before upload.
- **Family vaults:** invite up to 10 people with a one-time link. Removing someone re-keys the vault (new keys for everything; files they could already open
  are re-wrapped, not re-encrypted, so a copy of an old file key would still open those old files).
- **Emergency access:** pick trusted contacts and a waiting time (1–7 days). If they request
  access you get an alert and can deny it; otherwise they get read-only access after the wait.
  Honest limit: the waiting time is enforced by the server.
- **Health:** flags weak, reused and breached passwords and expiring cards/IDs. Breach checks send
  only a 5-character fragment of a password fingerprint, never the password.

Design details: [docs/design/VAULT.md](../docs/design/VAULT.md).
