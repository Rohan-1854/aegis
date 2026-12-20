/**
 * Family vault cryptography. See docs/design/VAULT.md §5.
 *
 * Invites: the link carries a 32-byte secret in its #fragment (never sent to a server).
 * The invitee proves possession by MACing (vault, invite, their user id, their public key).
 * The owner's browser recovers the secret (stored encrypted with the vault key), checks the
 * MAC, and only then wraps the vault key to that public key, so a server that swaps in its
 * own key is caught.
 *
 * Pins: each member's confirmed public key is stored encrypted with the vault key. When the
 * vault is re-keyed, the owner's browser uses the pinned key, not whatever the server says.
 *
 * Epochs: every re-key bumps the epoch, which is bound into each member's wrapped-key AAD,
 * so the server can't hand a member an old (pre-removal) vault key without it failing.
 */
import {
  AAD, DecryptionError, b64u, decryptBytes, decryptJson, eciesWrap, encryptBytes, encryptJson,
  fromB64u, generateWrappableKey, randomBytes, unwrapKeyForRewrap, utf8, wrapKey,
  type Envelope,
} from "./core";
import type { EncryptedFile } from "./files";
import { openItemKey, type EncryptedItem, type UnlockedIdentity } from "./keyring";

const subtle = globalThis.crypto.subtle;
// Wraps item/file keys; also encrypts small vault metadata (name, pins, invite secrets) under distinct AADs.
export const VK_USAGES: KeyUsage[] = ["wrapKey", "unwrapKey", "encrypt", "decrypt"];

export class KeyChangedError extends Error {
  constructor(public who: string) {
    super(`${who}'s security key doesn't match the one you confirmed. Nothing was shared. If the mismatch persists, revoke this member and verify the safety code with them independently before re-inviting.`);
    this.name = "KeyChangedError";
  }
}

// ------------------------------------------------------------------ vault name + pins
export async function encryptVaultName(vk: CryptoKey, vaultId: string, name: string): Promise<Envelope> {
  return encryptJson(vk, { name: name.trim().slice(0, 80) }, AAD.vaultName(vaultId));
}

export async function decryptVaultName(vk: CryptoKey, vaultId: string, env: Envelope): Promise<string> {
  const v = await decryptJson<{ name: unknown }>(vk, env, AAD.vaultName(vaultId));
  if (typeof v?.name !== "string") throw new DecryptionError();
  return v.name;
}

export function pinMember(vk: CryptoKey, vaultId: string, userId: string, publicKey: string): Promise<Envelope> {
  return encryptBytes(vk, fromB64u(publicKey), AAD.memberPin(vaultId, userId));
}

export async function openPin(vk: CryptoKey, vaultId: string, userId: string, env: Envelope): Promise<string> {
  const raw = await decryptBytes(vk, env, AAD.memberPin(vaultId, userId));
  if (raw.length !== 32) throw new DecryptionError();
  return b64u(raw);
}

// ------------------------------------------------------------------ create
export async function createFamilyVault(id: UnlockedIdentity, name: string) {
  const vaultId = crypto.randomUUID();
  const vk = await generateWrappableKey(VK_USAGES);
  return {
    id: vaultId,
    wrapped_vk: await eciesWrap(vk, id.publicKey, AAD.vaultKey(vaultId, id.userId, 1)),
    enc_name: await encryptVaultName(vk, vaultId, name),
    enc_pin: await pinMember(vk, vaultId, id.userId, id.publicKey),
  };
}

// ------------------------------------------------------------------ invites
/** HMAC key from a link secret. Shared by family invites and emergency invites (messages differ). */
export async function macKey(secret: Uint8Array<ArrayBuffer>, usage: "sign" | "verify"): Promise<CryptoKey> {
  const base = await subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: utf8("aegis/v1/invite-mac") },
    base, { name: "HMAC", hash: "SHA-256", length: 256 }, false, [usage]);
}

/** Owner: make an invite. Returns what the server stores and the link fragment to share. */
export async function newInvite(vk: CryptoKey, vaultId: string) {
  const id = crypto.randomUUID();
  const secret = randomBytes(32);
  const enc_secret = await encryptBytes(vk, secret, AAD.inviteSecret(vaultId, id));
  return { id, enc_secret, fragment: `join=${id}.${b64u(secret)}` };
}

export function parseInviteFragment(hash: string): { inviteId: string; secret: string } | null {
  const m = /^#?join=([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$/i.exec(hash);
  return m ? { inviteId: m[1].toLowerCase(), secret: m[2] } : null;
}

/** Invitee: prove we hold the link's secret, bound to our own (verified) public key. */
export async function inviteMac(secretB64: string, vaultId: string, inviteId: string, id: UnlockedIdentity): Promise<string> {
  const secret = fromB64u(secretB64);
  if (secret.length !== 32) throw new Error("This invite link is incomplete. Ask for a new one.");
  const key = await macKey(secret, "sign");
  return b64u(await subtle.sign("HMAC", key, utf8(AAD.inviteMac(vaultId, inviteId, id.userId, id.publicKey))));
}

/** Owner: check the invitee's MAC against the secret we encrypted when creating the invite. */
export async function verifyInvite(
  vk: CryptoKey, vaultId: string, inviteId: string, encSecret: Envelope, userId: string, publicKey: string, mac: string,
): Promise<boolean> {
  const secret = await decryptBytes(vk, encSecret, AAD.inviteSecret(vaultId, inviteId));
  const key = await macKey(secret, "verify");
  secret.fill(0);
  const sig = fromB64u(mac);
  if (sig.length !== 32) return false;
  return subtle.verify("HMAC", key, sig, utf8(AAD.inviteMac(vaultId, inviteId, userId, publicKey))); // constant-time
}

/** Owner: share the vault key with a verified member. `vk` must be an extractable copy. */
export async function shareVaultKey(vk: CryptoKey, vaultId: string, epoch: number, userId: string, publicKey: string) {
  return {
    epoch,
    wrapped_vk: await eciesWrap(vk, publicKey, AAD.vaultKey(vaultId, userId, epoch)),
    enc_pin: await pinMember(vk, vaultId, userId, publicKey),
  };
}


// ------------------------------------------------------------------ rotation
export interface MemberForRotation {
  user_id: string;
  display_name: string;
  public_key: string | null;
  enc_pin: Envelope | null;
}

/** Only constructed from this client's authentication results. No server drop flags. */
export class RecoveryRequired extends Error {
  constructor(
    readonly snapshot: string,
    readonly items: { id: string; version: number }[],
    readonly files: { id: string; item_id: string }[],
  ) {
    super("Some entries could not be authenticated. The vault remains frozen.");
  }
}

/**
 * Re-key a vault: new vault key at epoch+1, a NEW item key for every item (its data
 * re-encrypted as the next version), file keys re-wrapped, the key re-shared only with the
 * remaining members, each to their PINNED public key.
 */
export async function rotateVault(args: {
  identity: UnlockedIdentity;
  vaultId: string;
  epoch: number;
  oldKey: CryptoKey;
  name: Envelope | null;
  members: MemberForRotation[];
  confirmed?: RecoveryRequired;
  items: EncryptedItem[];
  files: EncryptedFile[];
}) {
  const { identity, vaultId, oldKey } = args;
  if (!args.name) throw new Error("Cannot verify this vault's key. Reload. Nothing will be deleted.");
  const verifiedName = await decryptVaultName(oldKey, vaultId, args.name);
  const epoch = args.epoch + 1;
  const vk = await generateWrappableKey(VK_USAGES);

  const members = [];
  for (const m of args.members) {
    let pub: string;
    if (m.user_id === identity.userId) {
      pub = identity.publicKey; // our own key, proven by having unlocked with it
    } else {
      if (!m.enc_pin || !m.public_key) throw new KeyChangedError(m.display_name);
      pub = await openPin(oldKey, vaultId, m.user_id, m.enc_pin).catch(() => { throw new KeyChangedError(m.display_name); });
      if (pub !== m.public_key) throw new KeyChangedError(m.display_name);
    }
    const { wrapped_vk, enc_pin } = await shareVaultKey(vk, vaultId, epoch, m.user_id, pub);
    members.push({ user_id: m.user_id, wrapped_vk, enc_pin }); // exactly the server's shape
  }

  const drop_items: RecoveryRequired["items"] = [];
  const drop_files: RecoveryRequired["files"] = [];
  const items = [];
  for (const it of args.items) {
    // Preserve the authenticated padded bytes exactly. Rotation must not apply
    // editor limits, parse unknown formats, or expand a near-limit envelope.
    let padded: Uint8Array<ArrayBuffer>;
    try {
      const oldItemKey = await openItemKey(oldKey, vaultId, it);
      padded = await decryptBytes(oldItemKey, it.data, AAD.itemData(vaultId, it.id, it.version));
    } catch (error) {
      if (!(error instanceof DecryptionError && error.authenticationFailed)) throw error;
      drop_items.push({ id: it.id, version: it.version });
      continue;
    }
    const ik = await generateWrappableKey(["encrypt", "decrypt"]);
    const version = it.version + 1;
    items.push({
      id: it.id, version,
      enc_key: await wrapKey("raw", ik, vk, AAD.itemKey(vaultId, it.id)),
      data: await encryptBytes(ik, padded, AAD.itemData(vaultId, it.id, version)),
    });
  }

  const files = [];
  for (const f of args.files) {
    const aad = AAD.fileKey(vaultId, f.item_id, f.id);
    if (drop_items.some(item => item.id === f.item_id)) {
      drop_files.push({ id: f.id, item_id: f.item_id });
      continue;
    }
    let fk: CryptoKey;
    try {
      fk = await unwrapKeyForRewrap(f.enc_key, oldKey, aad, ["encrypt", "decrypt"]);
    } catch (error) {
      if (!(error instanceof DecryptionError && error.authenticationFailed)) throw error;
      drop_files.push({ id: f.id, item_id: f.item_id });
      continue;
    }
    files.push({ id: f.id, enc_key: await wrapKey("raw", fk, vk, aad) });
  }

  if ((drop_items.length || drop_files.length) && !items.length && !files.length) {
    throw new Error("No entries could be authenticated. The vault remains frozen. Nothing will be deleted.");
  }
  const enc_name = await encryptVaultName(vk, vaultId, verifiedName);

  if (drop_items.length || drop_files.length || args.confirmed) {
    // Compare the actual envelopes as well as IDs and versions on the second pass.
    const snapshot = JSON.stringify([vaultId, epoch, args.name, args.members, args.items, args.files, drop_items, drop_files]);
    if (snapshot !== args.confirmed?.snapshot) {
      if (args.confirmed) throw new Error("The snapshot changed. Reload and review the recovery list again.");
      throw new RecoveryRequired(snapshot, drop_items, drop_files);
    }
  }
  return { epoch, members, enc_name, items, files, drop_items, drop_files };
}

