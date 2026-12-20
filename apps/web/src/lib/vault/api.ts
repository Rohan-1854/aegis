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
  enc_name: Envelope | null;
  key_epoch: number;
  needs_rotation: boolean;
  unfinished_uploads?: string[];
  member_count: number;
  owner_name: string | null;
}

export interface Member {
  user_id: string;
  display_name: string;
  username: string;
  role: "owner" | "admin" | "member";
  public_key: string | null;
  enc_pin: Envelope | null;
  added_at: string;
}

export interface Invite {
  id: string;
  status: "pending" | "accepted";
  enc_secret: Envelope;
  expires_at: string;
  expired: boolean;
  mac: string | null;
  invitee: { user_id: string; display_name: string; username: string; public_key: string | null } | null;
}

export interface InviteInfo {
  id: string;
  vault_id: string;
  inviter: string;
  expired: boolean;
  status: "pending" | "accepted" | "accepted_by_you" | "member";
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

export interface Person { user_id: string; display_name: string; username: string; public_key: string | null }

export interface MyGrant {
  id: string;
  vault_id: string;
  status: "invited" | "accepted" | "active" | "requested" | "released";
  wait_hours: number;
  enc_secret: Envelope;
  mac: string | null;
  contact: Person | null;
  invite_expired: boolean;
  requested_at: string | null;
  release_at: string | null;
}

export interface TrustedGrant {
  id: string;
  owner: string;
  owner_id: string;
  status: "active" | "requested" | "released" | "accepted";
  wait_hours: number;
  vault_id: string | null;
  requested_at: string | null;
  release_at: string | null;
  wrapped_vk: EciesEnvelope | null;
}

export interface EmergencyAlert { id: string; contact: string; release_at: string; released: boolean }

export interface ScorePart { id: string; label: string; max: number; points: number; tip: string | null }

export const emergencyApi = {
  create: (body: { id: string; enc_secret: Envelope; wait_hours: number }) =>
    api<{ id: string; vault_id: string; expires_at: string }>("/api/vault/emergency", { method: "POST", body: JSON.stringify(body) }),
  mine: () => api<MyGrant[]>("/api/vault/emergency/mine"),
  alerts: () => api<EmergencyAlert[]>("/api/vault/emergency/alerts"),
  confirm: (gid: string, wrapped_vk: EciesEnvelope) =>
    api(`/api/vault/emergency/${encodeURIComponent(gid)}/confirm`, { method: "POST", body: JSON.stringify({ wrapped_vk }) }),
  deny: (gid: string) => api(`/api/vault/emergency/${encodeURIComponent(gid)}/deny`, { method: "POST" }),
  revoke: async (gid: string, reason: "revoked" | "bad_mac" = "revoked") => {
    await ok(await fetch(`/api/vault/emergency/${encodeURIComponent(gid)}?reason=${reason}`, { method: "DELETE", credentials: "same-origin" }),
      "Couldn't remove the contact.");
  },
  viewInvite: (gid: string) =>
    api<{ id: string; owner: string; wait_hours: number; expired: boolean; status: string }>(`/api/vault/emergency/invite/${encodeURIComponent(gid)}`),
  accept: (gid: string, mac: string) =>
    api(`/api/vault/emergency/invite/${encodeURIComponent(gid)}/accept`, { method: "POST", body: JSON.stringify({ mac }) }),
  trusted: () => api<TrustedGrant[]>("/api/vault/emergency/trusted"),
  request: (gid: string) => api<{ release_at: string }>(`/api/vault/emergency/${encodeURIComponent(gid)}/request`, { method: "POST" }),
  items: (gid: string) => api<ServerItem[]>(`/api/vault/emergency/${encodeURIComponent(gid)}/items`),
  files: (gid: string) => api<ServerFile[]>(`/api/vault/emergency/${encodeURIComponent(gid)}/files`),
  chunk: async (gid: string, fid: string, i: number) => {
    const res = await ok(await fetch(`/api/vault/emergency/${encodeURIComponent(gid)}/files/${encodeURIComponent(fid)}/chunks/${i}`,
      { credentials: "same-origin", cache: "no-store" }), "Couldn't download the file.");
    return new Uint8Array(await res.arrayBuffer());
  },
};

export const healthApi = {
  save: (h: { score: number; total: number; weak: number; reused: number; breached: number; expiring: number; breach_checked: boolean }) =>
    api("/api/vault/health", { method: "PUT", body: JSON.stringify(h) }),
  score: () => api<{ score: number; max: number; parts: ScorePart[] }>("/api/score"),
};

export const vaultApi = {
  keys: () => api<KeysResponse>("/api/vault/keys"),
  setup: (p: SetupPayload) => api<{ ok: true }>("/api/vault/setup", { method: "POST", body: JSON.stringify(p) }),
  vaults: () => api<VaultInfo[]>("/api/vault/vaults"),
  items: (vid: string) => api<ServerItem[]>(`/api/vault/vaults/${encodeURIComponent(vid)}/items`),
  create: (vid: string, item: EncryptedItem, epoch = 1) =>
    api<ServerItem>(`/api/vault/vaults/${encodeURIComponent(vid)}/items`, {
      method: "POST",
      body: JSON.stringify({ id: item.id, enc_key: item.enc_key, data: item.data, epoch }),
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
  uploadFile: async (vid: string, itemId: string, f: SealedFile, epoch: number, onProgress?: (done: number, total: number) => void) => {
    await api(`${v(vid)}/items/${encodeURIComponent(itemId)}/files`, {
      method: "POST",
      body: JSON.stringify({
        epoch, id: f.id, enc_key: f.enc_key, enc_meta: f.enc_meta,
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
  // ---- family vaults
  createFamily: (body: unknown) => api<{ id: string }>("/api/vault/family", { method: "POST", body: JSON.stringify(body) }),
  deleteVault: async (vid: string) => {
    await ok(await fetch(v(vid), { method: "DELETE", credentials: "same-origin" }), "Couldn't delete the vault.");
  },
  members: (vid: string) => api<Member[]>(`${v(vid)}/members`),
  revokeMember: async (vid: string, userId: string) => {
    await ok(await fetch(`${v(vid)}/members/${encodeURIComponent(userId)}`, { method: "DELETE", credentials: "same-origin" }),
      "Could not confirm revocation. Reload the member list before retrying.");
  },
  leave: async (vid: string) => {
    await ok(await fetch(`${v(vid)}/members/me`, { method: "DELETE", credentials: "same-origin" }), "Couldn't leave the vault.");
  },
  invites: (vid: string) => api<Invite[]>(`${v(vid)}/invites`),
  createInvite: (vid: string, body: { id: string; enc_secret: Envelope; epoch: number }) =>
    api<{ id: string; expires_at: string }>(`${v(vid)}/invites`, { method: "POST", body: JSON.stringify(body) }),
  cancelInvite: async (vid: string, iid: string, reason: "cancelled" | "bad_mac" = "cancelled") => {
    await ok(await fetch(`${v(vid)}/invites/${encodeURIComponent(iid)}?reason=${reason}`, { method: "DELETE", credentials: "same-origin" }),
      "Couldn't cancel the invite.");
  },
  confirmInvite: (vid: string, iid: string, body: { epoch: number; wrapped_vk: EciesEnvelope; enc_pin: Envelope }) =>
    api(`${v(vid)}/invites/${encodeURIComponent(iid)}/confirm`, { method: "POST", body: JSON.stringify(body) }),
  viewInvite: (iid: string) => api<InviteInfo>(`/api/vault/invites/${encodeURIComponent(iid)}`),
  acceptInvite: (iid: string, mac: string) =>
    api(`/api/vault/invites/${encodeURIComponent(iid)}/accept`, { method: "POST", body: JSON.stringify({ mac }) }),
  rotate: (vid: string, body: unknown) => api<{ epoch: number }>(`${v(vid)}/rotate`, { method: "POST", body: JSON.stringify(body) }),
  remove: async (vid: string, id: string) => {
    const res = await fetch(`/api/vault/vaults/${encodeURIComponent(vid)}/items/${encodeURIComponent(id)}`, {
      method: "DELETE",
      credentials: "same-origin",
    });
    if (!res.ok) throw new Error("Couldn't delete the item. Please try again.");
  },
};
