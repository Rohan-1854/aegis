/**
 * Aegis Vault cryptography (format v1). See docs/design/VAULT.md.
 *
 * Only WebCrypto primitives: AES-256-GCM, HKDF-SHA-256, X25519.
 * Every ciphertext is bound to its context via AAD, so the server cannot
 * move ciphertexts between users, vaults, items or versions.
 */

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const FORMAT_VERSION = 1 as const;

export interface Envelope {
  v: 1;
  iv: string; // base64url, 12 bytes
  ct: string; // base64url ciphertext incl. 16-byte GCM tag
}

export interface EciesEnvelope extends Envelope {
  epk: string; // base64url, sender's ephemeral X25519 public key (32 bytes)
}

export class DecryptionError extends Error {
  authenticationFailed = false;
  constructor(msg = "Could not decrypt: wrong key or the data was tampered with.") {
    super(msg);
    this.name = "DecryptionError";
  }
}

// ------------------------------------------------------------------ bytes
export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export function b64u(bytes: Uint8Array | ArrayBuffer): string {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64u(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new DecryptionError("Malformed data.");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const utf8 = (s: string) => enc.encode(s);

// ------------------------------------------------------------------ AAD contexts
/** Every AAD string lives here so they can't drift between encrypt and decrypt. */
export const AAD = {
  userKey: (userId: string, method: string) => `aegis/v1/uk|${userId}|${method}`,
  privateKey: (userId: string) => `aegis/v1/privkey|${userId}`,
  /** Epoch 1 keeps the original string so existing vaults stay readable. */
  vaultKey: (vaultId: string, recipientUserId: string, epoch = 1) =>
    `aegis/v1/vk|${vaultId}|${recipientUserId}${epoch === 1 ? "" : `|e${epoch}`}`,
  vaultName: (vaultId: string) => `aegis/v1/vault-name|${vaultId}`,
  memberPin: (vaultId: string, userId: string) => `aegis/v1/pin|${vaultId}|${userId}`,
  inviteSecret: (vaultId: string, inviteId: string) => `aegis/v1/invite-secret|${vaultId}|${inviteId}`,
  inviteMac: (vaultId: string, inviteId: string, userId: string, publicKey: string) =>
    `aegis/v1/invite|${vaultId}|${inviteId}|${userId}|${publicKey}`,
  emergencySecret: (grantId: string) => `aegis/v1/emergency-secret|${grantId}`,
  emergencyMac: (grantId: string, userId: string, publicKey: string) => `aegis/v1/emergency|${grantId}|${userId}|${publicKey}`,
  emergencyVaultKey: (vaultId: string, contactId: string, grantId: string) => `aegis/v1/emergency-vk|${vaultId}|${contactId}|${grantId}`,
  itemKey: (vaultId: string, itemId: string) => `aegis/v1/ik|${vaultId}|${itemId}`,
  itemData: (vaultId: string, itemId: string, version: number) => `aegis/v1/item|${vaultId}|${itemId}|${version}|data`,
  fileKey: (vaultId: string, itemId: string, fileId: string) => `aegis/v1/fk|${vaultId}|${itemId}|${fileId}`,
  fileMeta: (vaultId: string, fileId: string) => `aegis/v1/file|${vaultId}|${fileId}|meta`,
  fileChunk: (vaultId: string, fileId: string, index: number, last: boolean) =>
    `aegis/v1/file|${vaultId}|${fileId}|chunk|${index}|${last ? 1 : 0}`,
};

// ------------------------------------------------------------------ keys
/** A fresh random AES-256 key. Extractable only so it can be wrapped once. */
export function generateWrappableKey(usages: KeyUsage[]): Promise<CryptoKey> {
  return subtle.generateKey({ name: "AES-GCM", length: 256 }, true, usages);
}

export async function hkdfKey(ikm: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, info: string, usages: KeyUsage[]): Promise<CryptoKey> {
  const base = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8(info) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

export function generateUserKeyPair(): Promise<CryptoKeyPair> {
  return subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]) as Promise<CryptoKeyPair>;
}

export async function exportPublicKey(pub: CryptoKey): Promise<string> {
  return b64u(await subtle.exportKey("raw", pub));
}

export function importPublicKey(b64: string): Promise<CryptoKey> {
  const raw = fromB64u(b64);
  if (raw.length !== 32) throw new DecryptionError("Invalid public key.");
  return subtle.importKey("raw", raw, { name: "X25519" }, true, []);
}

/** Short, human-comparable fingerprint of a public key (for "safety numbers"). */
export async function fingerprint(pubB64: string): Promise<string> {
  const h = new Uint8Array(await subtle.digest("SHA-256", fromB64u(pubB64)));
  return Array.from(h.slice(0, 10), (b) => b.toString(16).padStart(2, "0")).join("").match(/.{4}/g)!.join(" ");
}

// ------------------------------------------------------------------ AES-GCM envelopes
async function gcmParams(aad: string, iv: Uint8Array<ArrayBuffer>): Promise<AesGcmParams> {
  return { name: "AES-GCM", iv, additionalData: utf8(aad), tagLength: 128 };
}

export async function encryptBytes(key: CryptoKey, plaintext: Uint8Array<ArrayBuffer>, aad: string): Promise<Envelope> {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt(await gcmParams(aad, iv), key, plaintext);
  return { v: FORMAT_VERSION, iv: b64u(iv), ct: b64u(ct) };
}

export async function decryptBytes(key: CryptoKey, env: Envelope, aad: string): Promise<Uint8Array<ArrayBuffer>> {
  checkEnvelope(env);
  try {
    return new Uint8Array(await subtle.decrypt(await gcmParams(aad, fromB64u(env.iv)), key, fromB64u(env.ct)));
  } catch (cause) {
    const error = new DecryptionError();
    error.authenticationFailed = cause instanceof DOMException && cause.name === "OperationError";
    throw error;
  }
}

export async function wrapKey(format: "raw" | "pkcs8", key: CryptoKey, kek: CryptoKey, aad: string): Promise<Envelope> {
  const iv = randomBytes(12);
  const ct = await subtle.wrapKey(format, key, kek, await gcmParams(aad, iv));
  return { v: FORMAT_VERSION, iv: b64u(iv), ct: b64u(ct) };
}

export async function unwrapKey(
  format: "raw" | "pkcs8",
  env: Envelope,
  kek: CryptoKey,
  aad: string,
  algorithm: AlgorithmIdentifier | AesKeyAlgorithm,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  checkEnvelope(env);
  try {
    // extractable = false: once unwrapped, raw key bytes can never be read back out.
    return await subtle.unwrapKey(format, fromB64u(env.ct), kek, await gcmParams(aad, fromB64u(env.iv)), algorithm, false, usages);
  } catch (cause) {
    const error = new DecryptionError();
    error.authenticationFailed = cause instanceof DOMException && cause.name === "OperationError";
    throw error;
  }
}

/**
 * Like unwrapKey, but the result can be re-wrapped. Used only for short-lived copies when
 * a key must be shared or re-wrapped (vault key to a new member, file keys on rotation).
 */
export async function unwrapKeyForRewrap(env: Envelope, kek: CryptoKey, aad: string, usages: KeyUsage[]): Promise<CryptoKey> {
  checkEnvelope(env);
  try {
    return await subtle.unwrapKey("raw", fromB64u(env.ct), kek, await gcmParams(aad, fromB64u(env.iv)),
      { name: "AES-GCM", length: 256 }, true, usages);
  } catch (cause) {
    const error = new DecryptionError();
    error.authenticationFailed = cause instanceof DOMException && cause.name === "OperationError";
    throw error;
  }
}

function checkEnvelope(env: Envelope) {
  if (!env || env.v !== FORMAT_VERSION || typeof env.iv !== "string" || typeof env.ct !== "string") {
    throw new DecryptionError("Unsupported or malformed encrypted data.");
  }
  if (fromB64u(env.iv).length !== 12) throw new DecryptionError("Malformed data.");
}

// ------------------------------------------------------------------ ECIES (wrap a key to someone's public key)
async function eciesKek(priv: CryptoKey, pub: CryptoKey, epkRaw: Uint8Array<ArrayBuffer>, recipientRaw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub }, priv, 256));
  // All-zero output means a low-order (malicious) public key.
  if (shared.every((b) => b === 0)) throw new DecryptionError("Invalid public key.");
  const salt = new Uint8Array(64);
  salt.set(epkRaw, 0);
  salt.set(recipientRaw, 32);
  return hkdfKey(shared, salt, "aegis/v1/ecies", ["wrapKey", "unwrapKey"]);
}

/** Wrap an AES key so only the holder of recipientPub's private key can unwrap it. */
export async function eciesWrap(key: CryptoKey, recipientPubB64: string, aad: string): Promise<EciesEnvelope> {
  const recipient = await importPublicKey(recipientPubB64);
  const eph = await generateUserKeyPair();
  const epkRaw = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const kek = await eciesKek(eph.privateKey, recipient, epkRaw, fromB64u(recipientPubB64));
  return { ...(await wrapKey("raw", key, kek, aad)), epk: b64u(epkRaw) };
}

export async function eciesUnwrap(
  env: EciesEnvelope,
  myPriv: CryptoKey,
  myPubB64: string,
  aad: string,
  usages: KeyUsage[],
  opts: { extractable?: boolean } = {},
): Promise<CryptoKey> {
  const epk = await importPublicKey(env.epk);
  const kek = await eciesKek(myPriv, epk, fromB64u(env.epk), fromB64u(myPubB64));
  if (opts.extractable) return unwrapKeyForRewrap(env, kek, aad, usages);
  return unwrapKey("raw", env, kek, aad, { name: "AES-GCM", length: 256 }, usages);
}

// ------------------------------------------------------------------ padding (hide exact lengths)
/** ISO/IEC 7816-4 padding to a multiple of `bucket` bytes. */
export function pad(data: Uint8Array, bucket = 1024): Uint8Array<ArrayBuffer> {
  const total = Math.ceil((data.length + 1) / bucket) * bucket;
  const out = new Uint8Array(total);
  out.set(data);
  out[data.length] = 0x80;
  return out;
}

export function unpad(data: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  let i = data.length - 1;
  while (i >= 0 && data[i] === 0) i--;
  if (i < 0 || data[i] !== 0x80) throw new DecryptionError("Malformed padding.");
  return data.slice(0, i);
}

export async function encryptJson(key: CryptoKey, value: unknown, aad: string): Promise<Envelope> {
  return encryptBytes(key, pad(enc.encode(JSON.stringify(value))), aad);
}

export async function decryptJson<T>(key: CryptoKey, env: Envelope, aad: string): Promise<T> {
  return JSON.parse(dec.decode(unpad(await decryptBytes(key, env, aad)))) as T;
}
