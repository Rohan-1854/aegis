import { api } from "@/lib/api";
import type { EciesEnvelope, Envelope } from "@/lib/crypto/core";
import type { EncryptedItem, KeysResponse, SetupPayload } from "@/lib/crypto/keyring";

export interface VaultInfo {
  id: string;
  kind: "personal" | "family";
  role: "owner" | "admin" | "member";
  wrapped_vk: EciesEnvelope;
  item_count: number;
}

export type ServerItem = EncryptedItem & { updated_at: string };

export const vaultApi = {
  keys: () => api<KeysResponse>("/api/vault/keys"),
  setup: (p: SetupPayload) => api<{ ok: true }>("/api/vault/setup", { method: "POST", body: JSON.stringify(p) }),
  vaults: () => api<VaultInfo[]>("/api/vault/vaults"),
  items: (vid: string) => api<ServerItem[]>(`/api/vault/vaults/${encodeURIComponent(vid)}/items`),
  create: (vid: string, item: EncryptedItem) =>
    api<ServerItem>(`/api/vault/vaults/${encodeURIComponent(vid)}/items`, {
      method: "POST",
      body: JSON.stringify({ id: item.id, enc_key: item.enc_key, data: item.data }),
    }),
  update: (vid: string, id: string, version: number, data: Envelope) =>
    api<ServerItem>(`/api/vault/vaults/${encodeURIComponent(vid)}/items/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify({ version, data }),
    }),
  addPrfMethod: (m: { credential_id: string; salt: string; wrapped_uk: Envelope }) =>
    api<{ id: string }>("/api/vault/unlock-methods/prf", { method: "POST", body: JSON.stringify(m) }),
  removeUnlockMethod: async (id: string) => {
    const res = await fetch(`/api/vault/unlock-methods/${encodeURIComponent(id)}`, { method: "DELETE", credentials: "same-origin" });
    if (!res.ok) throw new Error("Couldn't remove it. Please try again.");
  },
  remove: async (vid: string, id: string) => {
    const res = await fetch(`/api/vault/vaults/${encodeURIComponent(vid)}/items/${encodeURIComponent(id)}`, {
      method: "DELETE",
      credentials: "same-origin",
    });
    if (!res.ok) throw new Error("Couldn't delete the item. Please try again.");
  },
};
