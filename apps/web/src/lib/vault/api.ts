import { api } from "@/lib/api";
import type { EciesEnvelope, Envelope } from "@/lib/crypto/core";
import type { EncryptedFile, SealedFile } from "@/lib/crypto/files";
import type { EncryptedItem, KeysResponse, SetupPayload } from "@/lib/crypto/keyring";

export interface VaultInfo {
  id: string;
  kind: "personal" | "family";
  role: "owner" | "admin" | "member";
  wrapped_vk: EciesEnvelope;
  item_count: number;
}

export type ServerItem = EncryptedItem & { updated_at: string };
export type ServerFile = EncryptedFile & { total_bytes: number; created_at: string };
export interface Usage { used_bytes: number; quota_bytes: number; max_file_bytes: number }

const v = (vid: string) => `/api/vault/vaults/${encodeURIComponent(vid)}`;

async function ok(res: Response, fallback: string) {
  if (res.ok) return res;
  let msg = fallback;
  try {
    const body = await res.json();
    if (typeof body.detail === "string") msg = body.detail;
  } catch {}
  throw new Error(msg);
}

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
  files: (vid: string) => api<ServerFile[]>(`${v(vid)}/files`),
  usage: (vid: string) => api<Usage>(`${v(vid)}/usage`),
  /** Upload an already-encrypted file: reserve, send each chunk, then complete. */
  uploadFile: async (vid: string, itemId: string, f: SealedFile, onProgress?: (done: number, total: number) => void) => {
    await api(`${v(vid)}/items/${encodeURIComponent(itemId)}/files`, {
      method: "POST",
      body: JSON.stringify({
        id: f.id, enc_key: f.enc_key, enc_meta: f.enc_meta,
        chunk_count: f.chunks.length, total_bytes: f.chunks.reduce((n, c) => n + c.length, 0),
      }),
    });
    for (const [i, chunk] of f.chunks.entries()) {
      await ok(await fetch(`${v(vid)}/files/${encodeURIComponent(f.id)}/chunks/${i}`, {
        method: "PUT", credentials: "same-origin", headers: { "Content-Type": "application/octet-stream" }, body: chunk,
      }), "Upload failed. Please try again.");
      onProgress?.(i + 1, f.chunks.length);
    }
    return api<ServerFile>(`${v(vid)}/files/${encodeURIComponent(f.id)}/complete`, { method: "POST" });
  },
  fileChunk: async (vid: string, fileId: string, index: number) => {
    const res = await ok(await fetch(`${v(vid)}/files/${encodeURIComponent(fileId)}/chunks/${index}`, { credentials: "same-origin", cache: "no-store" }),
      "Couldn't download the file. Please try again.");
    return new Uint8Array(await res.arrayBuffer());
  },
  removeFile: async (vid: string, fileId: string) => {
    await ok(await fetch(`${v(vid)}/files/${encodeURIComponent(fileId)}`, { method: "DELETE", credentials: "same-origin" }),
      "Couldn't delete the file. Please try again.");
  },
  remove: async (vid: string, id: string) => {
    const res = await fetch(`/api/vault/vaults/${encodeURIComponent(vid)}/items/${encodeURIComponent(id)}`, {
      method: "DELETE",
      credentials: "same-origin",
    });
    if (!res.ok) throw new Error("Couldn't delete the item. Please try again.");
  },
};
