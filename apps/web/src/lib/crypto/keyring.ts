/**
 * High-level vault key operations: setup, unlock, item encryption.
 * Pure functions over WebCrypto; no network calls here (easy to test).
 */
import {
  AAD,
  b64u,
  decryptJson,
  eciesUnwrap,
  eciesWrap,
  encryptBytes,
  pad,
  exportPublicKey,
  fromB64u,
  generateUserKeyPair,
  generateWrappableKey,
  randomBytes,
  unwrapKey,
  wrapKey,
  type EciesEnvelope,
  type Envelope,
} from "./core";
import { prfKek } from "./prf";
import { generateRecoveryKey, parseRecoveryKey, recoveryKek } from "./recovery";

export interface SetupPayload {
  public_key: string;
  enc_private_key: Envelope;
  recovery: { salt: string; wrapped_uk: Envelope };
  personal_vault: { id: string; wrapped_vk: EciesEnvelope };
}

/**
 * Create all keys for a new vault user. Returns what to send to the server
 * (only wrapped/encrypted keys) and the recovery key to show ONCE.
 */
export async function createKeys(userId: string): Promise<{ payload: SetupPayload; recoveryKey: string }> {
  const recovery = await generateRecoveryKey();
  const salt = randomBytes(16);
  const kek = await recoveryKek(recovery.bytes, salt);

  const userKey = await generateWrappableKey(["wrapKey", "unwrapKey"]);
  const pair = await generateUserKeyPair();
  const publicKey = await exportPublicKey(pair.publicKey);

  const vaultId = crypto.randomUUID();
  const vaultKey = await generateWrappableKey(["wrapKey", "unwrapKey"]);

  const payload: SetupPayload = {
    public_key: publicKey,
    enc_private_key: await wrapKey("pkcs8", pair.privateKey, userKey, AAD.privateKey(userId)),
    recovery: { salt: b64u(salt), wrapped_uk: await wrapKey("raw", userKey, kek, AAD.userKey(userId, "recovery")) },
    personal_vault: { id: vaultId, wrapped_vk: await eciesWrap(vaultKey, publicKey, AAD.vaultKey(vaultId, userId)) },
  };
  recovery.bytes.fill(0);
  return { payload, recoveryKey: recovery.display };
}

export interface KeysResponse {
  set_up: boolean;
  public_key: string | null;
  enc_private_key: Envelope | null;
  unlock_methods: { id: string; type: "recovery" | "prf" | "passphrase"; credential_id?: string | null; salt: string; wrapped_uk: Envelope; created_at?: string }[];
}

export interface UnlockedIdentity {
  userId: string;
  publicKey: string;
  privateKey: CryptoKey; // non-extractable
}

async function identityFromUserKey(userId: string, keys: KeysResponse, userKey: CryptoKey): Promise<UnlockedIdentity> {
  const privateKey = await unwrapKey("pkcs8", keys.enc_private_key!, userKey, AAD.privateKey(userId),
    { name: "X25519" }, ["deriveBits"]);
  return { userId, publicKey: keys.public_key!, privateKey };
}

/**
 * Unlock with the recovery key. With `exportableUserKey`, also returns the User Key in a
 * form that can be re-wrapped once (used only to enrol a passkey right now; never stored).
 */
export async function unlockWithRecoveryKey(
  userId: string, keys: KeysResponse, recoveryInput: string, opts: { exportableUserKey?: boolean } = {},
): Promise<UnlockedIdentity & { userKey?: CryptoKey }> {
  const method = keys.unlock_methods.find((m) => m.type === "recovery");
  if (!keys.set_up || !method || !keys.enc_private_key || !keys.public_key) throw new Error("Vault is not set up.");
  const bytes = await parseRecoveryKey(recoveryInput);
  const kek = await recoveryKek(bytes, fromB64u(method.salt));
  bytes.fill(0);
  const aad = AAD.userKey(userId, "recovery");
  const params = { name: "AES-GCM", length: 256 } as const;
  const userKey = await unwrapKey("raw", method.wrapped_uk, kek, aad, params, ["wrapKey", "unwrapKey"]);
  const identity = await identityFromUserKey(userId, keys, userKey);
  if (!opts.exportableUserKey) return identity;
  // Second unwrap with extractable=true, only so wrapKey() can re-wrap it for the passkey.
  const exportable = await crypto.subtle.unwrapKey("raw", fromB64u(method.wrapped_uk.ct), kek,
    { name: "AES-GCM", iv: fromB64u(method.wrapped_uk.iv), additionalData: new TextEncoder().encode(aad), tagLength: 128 },
    params, true, ["wrapKey", "unwrapKey"]);
  return { ...identity, userKey: exportable };
}

/** Unlock with the secret a passkey produced (PRF). */
export async function unlockWithPrf(userId: string, keys: KeysResponse, credentialId: string, prfOutput: Uint8Array<ArrayBuffer>): Promise<UnlockedIdentity> {
  const method = keys.unlock_methods.find((m) => m.type === "prf" && m.credential_id === credentialId);
  if (!keys.set_up || !method) throw new PasskeyNotEnrolledError();
  const kek = await prfKek(prfOutput, fromB64u(method.salt));
  prfOutput.fill(0);
  const userKey = await unwrapKey("raw", method.wrapped_uk, kek, AAD.userKey(userId, `prf:${credentialId}`),
    { name: "AES-GCM", length: 256 }, ["wrapKey", "unwrapKey"]);
  return identityFromUserKey(userId, keys, userKey);
}

/** Wrap the User Key for a passkey. Returns what the server stores; the PRF output is wiped. */
export async function makePrfMethod(userId: string, userKey: CryptoKey, credentialId: string, prfOutput: Uint8Array<ArrayBuffer>) {
  const salt = randomBytes(16);
  const kek = await prfKek(prfOutput, salt);
  prfOutput.fill(0);
  return {
    credential_id: credentialId,
    salt: b64u(salt),
    wrapped_uk: await wrapKey("raw", userKey, kek, AAD.userKey(userId, `prf:${credentialId}`)),
  };
}

export class PasskeyNotEnrolledError extends Error {
  constructor() {
    super("This passkey isn't set up to unlock your Vault yet. Use your recovery key once and tick “set up fingerprint unlock”.");
    this.name = "PasskeyNotEnrolledError";
  }
}

/** Open a vault key. `extractable` is only for the owner, briefly, to share or re-key the vault. */
export function openVaultKey(
  id: UnlockedIdentity, vaultId: string, wrapped: EciesEnvelope, epoch = 1, opts: { extractable?: boolean } = {},
): Promise<CryptoKey> {
  return eciesUnwrap(wrapped, id.privateKey, id.publicKey, AAD.vaultKey(vaultId, id.userId, epoch), ["wrapKey", "unwrapKey", "encrypt", "decrypt"], opts);
}

// ------------------------------------------------------------------ items
export interface EncryptedItem {
  id: string;
  version: number;
  enc_key: Envelope;
  data: Envelope;
}

/** Include the complete outer JSON and reserve one byte for the padding marker. */
export function encryptItemData(key: CryptoKey, value: unknown, aad: string) {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  const home = value && typeof value === "object" && "type" in value && value.type === "homenet";
  if (home && bytes.length >= 32768) {
    throw new RangeError("Home Net exceeds 32,767 bytes. Shorten the inventory before saving.");
  }
  return encryptBytes(key, pad(bytes, home ? 32768 : 1024), aad);
}

/** Encrypt a brand-new item: fresh item key, wrapped by the vault key. */
export async function sealNewItem<T>(vaultKey: CryptoKey, vaultId: string, value: T): Promise<EncryptedItem> {
  const id = crypto.randomUUID();
  const itemKey = await generateWrappableKey(["encrypt", "decrypt"]);
  return {
    id,
    version: 1,
    enc_key: await wrapKey("raw", itemKey, vaultKey, AAD.itemKey(vaultId, id)),
    data: await encryptItemData(itemKey, value, AAD.itemData(vaultId, id, 1)),
  };
}

export async function openItemKey(vaultKey: CryptoKey, vaultId: string, item: Pick<EncryptedItem, "id" | "enc_key">): Promise<CryptoKey> {
  return unwrapKey("raw", item.enc_key, vaultKey, AAD.itemKey(vaultId, item.id), { name: "AES-GCM", length: 256 }, ["encrypt", "decrypt"]);
}

export async function openItem<T>(vaultKey: CryptoKey, vaultId: string, item: EncryptedItem): Promise<{ value: T; itemKey: CryptoKey }> {
  const itemKey = await openItemKey(vaultKey, vaultId, item);
  return { value: await decryptJson<T>(itemKey, item.data, AAD.itemData(vaultId, item.id, item.version)), itemKey };
}

/** Re-encrypt an edited item as the next version (same item key, new IV, new AAD version). */
export async function sealItemUpdate<T>(itemKey: CryptoKey, vaultId: string, itemId: string, currentVersion: number, value: T) {
  const version = currentVersion + 1;
  return { version, data: await encryptItemData(itemKey, value, AAD.itemData(vaultId, itemId, version)) };
}
