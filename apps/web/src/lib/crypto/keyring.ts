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
  encryptJson,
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
  unlock_methods: { id: string; type: "recovery" | "prf" | "passphrase"; salt: string; wrapped_uk: Envelope }[];
}

export interface UnlockedIdentity {
  userId: string;
  publicKey: string;
  privateKey: CryptoKey; // non-extractable
}

export async function unlockWithRecoveryKey(userId: string, keys: KeysResponse, recoveryInput: string): Promise<UnlockedIdentity> {
  const method = keys.unlock_methods.find((m) => m.type === "recovery");
  if (!keys.set_up || !method || !keys.enc_private_key || !keys.public_key) throw new Error("Vault is not set up.");
  const bytes = await parseRecoveryKey(recoveryInput);
  const kek = await recoveryKek(bytes, fromB64u(method.salt));
  bytes.fill(0);
  const userKey = await unwrapKey("raw", method.wrapped_uk, kek, AAD.userKey(userId, "recovery"),
    { name: "AES-GCM", length: 256 }, ["wrapKey", "unwrapKey"]);
  const privateKey = await unwrapKey("pkcs8", keys.enc_private_key, userKey, AAD.privateKey(userId),
    { name: "X25519" }, ["deriveBits"]);
  return { userId, publicKey: keys.public_key, privateKey };
}

export function openVaultKey(id: UnlockedIdentity, vaultId: string, wrapped: EciesEnvelope): Promise<CryptoKey> {
  return eciesUnwrap(wrapped, id.privateKey, id.publicKey, AAD.vaultKey(vaultId, id.userId), ["wrapKey", "unwrapKey"]);
}

// ------------------------------------------------------------------ items
export interface EncryptedItem {
  id: string;
  version: number;
  enc_key: Envelope;
  data: Envelope;
}

/** Encrypt a brand-new item: fresh item key, wrapped by the vault key. */
export async function sealNewItem<T>(vaultKey: CryptoKey, vaultId: string, value: T): Promise<EncryptedItem> {
  const id = crypto.randomUUID();
  const itemKey = await generateWrappableKey(["encrypt", "decrypt"]);
  return {
    id,
    version: 1,
    enc_key: await wrapKey("raw", itemKey, vaultKey, AAD.itemKey(vaultId, id)),
    data: await encryptJson(itemKey, value, AAD.itemData(vaultId, id, 1)),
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
  return { version, data: await encryptJson(itemKey, value, AAD.itemData(vaultId, itemId, version)) };
}
