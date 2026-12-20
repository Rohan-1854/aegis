/** Emergency access actions: API calls around lib/crypto/emergency.ts. */
import { emergencyMac, newEmergencyInvite, openReleasedKey, verifyEmergency, wrapForContact } from "@/lib/crypto/emergency";
import { openFileMeta } from "@/lib/crypto/files";
import { openItem, openVaultKey, type UnlockedIdentity } from "@/lib/crypto/keyring";
import { emergencyApi, type TrustedGrant, type VaultInfo } from "./api";
import { displayItem } from "./home";
import { ITEM_TYPES, type ItemValue, type OpenFile, type OpenItem } from "./items";

export async function makeContactLink(vaultKey: CryptoKey, waitHours: number) {
  const inv = await newEmergencyInvite(vaultKey);
  const r = await emergencyApi.create({ id: inv.id, enc_secret: inv.enc_secret, wait_hours: waitHours });
  return { link: `${window.location.origin}/vault#${inv.fragment}`, expiresAt: r.expires_at };
}

/** Owner: verify each accepted contact's proof, then wrap the personal vault key for them. */
export async function confirmAcceptedContacts(identity: UnlockedIdentity, personal: VaultInfo) {
  const added: string[] = [];
  const blocked: string[] = [];
  const pending = (await emergencyApi.mine()).filter((g) => g.status === "accepted" && g.contact?.public_key && g.mac);
  if (!pending.length) return { added, blocked };
  const vk = await openVaultKey(identity, personal.id, personal.wrapped_vk, personal.key_epoch, { extractable: true });
  for (const g of pending) {
    const c = g.contact!;
    const ok = await verifyEmergency(vk, g.id, g.enc_secret, c.user_id, c.public_key!, g.mac!).catch(() => false);
    if (ok) {
      await emergencyApi.confirm(g.id, await wrapForContact(vk, personal.id, g.id, c.user_id, c.public_key!));
      added.push(c.display_name);
    } else {
      await emergencyApi.revoke(g.id, "bad_mac");
      blocked.push(c.display_name);
    }
  }
  return { added, blocked };
}

export async function acceptEmergency(identity: UnlockedIdentity, grantId: string, secret: string) {
  await emergencyApi.accept(grantId, await emergencyMac(secret, grantId, identity));
}

/** Contact: open a released vault, read-only. */
export async function openReleased(identity: UnlockedIdentity, g: TrustedGrant) {
  if (!g.wrapped_vk || !g.vault_id) throw new Error("Access hasn't been released yet.");
  const vaultId = g.vault_id;
  const key = await openReleasedKey(identity, vaultId, g.id, g.wrapped_vk);
  const items: OpenItem[] = [];
  let unreadable = 0;
  for (const it of await emergencyApi.items(g.id)) {
    try {
      const { value: raw, itemKey } = await openItem<unknown>(key, vaultId, it);
      const value = displayItem(raw) as ItemValue;
      if (!value || typeof value.title !== "string" || !(value.type in ITEM_TYPES)) throw new Error();
      items.push({ id: it.id, version: it.version, updatedAt: it.updated_at, itemKey, value });
    } catch {
      unreadable++;
    }
  }
  const files: OpenFile[] = [];
  for (const f of await emergencyApi.files(g.id)) {
    try {
      const { fileKey, meta } = await openFileMeta(key, vaultId, f);
      files.push({ id: f.id, itemId: f.item_id, fileKey, meta, chunkCount: f.chunk_count, createdAt: f.created_at });
    } catch {
      unreadable++;
    }
  }
  return { vaultId, items, files, unreadable };
}
