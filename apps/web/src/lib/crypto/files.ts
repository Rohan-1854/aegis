/**
 * Encrypted file attachments (format v1). See docs/design/VAULT.md §4.
 *
 * - Each file gets its own random File Key, wrapped by the vault key and bound to
 *   (vault, item, file) via AAD.
 * - Name / type / size are encrypted separately (padded to 1 KiB).
 * - The content is padded to 64 KiB buckets, then split into 1 MiB chunks. Each chunk is
 *   stored as iv || AES-GCM(ciphertext + tag) with AAD (vault, file, index, is-last), so
 *   reordering, swapping, dropping or truncating chunks makes decryption fail.
 */
import {
  AAD, DecryptionError, decryptJson, encryptJson, generateWrappableKey, pad, randomBytes, unpad, unwrapKey, wrapKey,
  type Envelope,
} from "./core";

const subtle = globalThis.crypto.subtle;

export const CHUNK_PLAIN = 1024 * 1024;
export const PAD_BUCKET = 64 * 1024;
export const MAX_FILE_BYTES = 25 * 1024 * 1024;
const IV = 12;

export interface FileMeta {
  name: string;
  type: string;
  size: number;
}

export interface SealedFile {
  id: string;
  enc_key: Envelope;
  enc_meta: Envelope;
  chunks: Uint8Array<ArrayBuffer>[];
}

export class FileTooLargeError extends Error {
  constructor() {
    super("Files can be up to 25 MB.");
    this.name = "FileTooLargeError";
  }
}

function cleanMeta(m: FileMeta): FileMeta {
  // Keep only the base name (no paths) and a sane, bounded type string.
  const name = (m.name.split(/[\\/]/).pop() || "file").replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 200) || "file";
  const type = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(m.type) ? m.type.toLowerCase().slice(0, 100) : "application/octet-stream";
  return { name, type, size: m.size };
}

async function encryptChunk(key: CryptoKey, data: Uint8Array<ArrayBuffer>, aad: string): Promise<Uint8Array<ArrayBuffer>> {
  const iv = randomBytes(IV);
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad), tagLength: 128 }, key, data));
  const out = new Uint8Array(IV + ct.length);
  out.set(iv, 0);
  out.set(ct, IV);
  return out;
}

async function decryptChunk(key: CryptoKey, blob: Uint8Array<ArrayBuffer>, aad: string): Promise<Uint8Array<ArrayBuffer>> {
  if (blob.length < IV + 16) throw new DecryptionError("File chunk is damaged.");
  try {
    return new Uint8Array(await subtle.decrypt(
      { name: "AES-GCM", iv: blob.slice(0, IV), additionalData: new TextEncoder().encode(aad), tagLength: 128 }, key, blob.slice(IV)));
  } catch {
    throw new DecryptionError("This file was damaged or tampered with.");
  }
}

/** Encrypt a file's bytes for upload. Nothing here leaves the browser unencrypted. */
export async function sealFile(
  vaultKey: CryptoKey, vaultId: string, itemId: string, content: Uint8Array<ArrayBuffer>, meta: FileMeta,
): Promise<SealedFile> {
  if (content.length > MAX_FILE_BYTES) throw new FileTooLargeError();
  const id = crypto.randomUUID();
  const fileKey = await generateWrappableKey(["encrypt", "decrypt"]);
  const padded = pad(content, PAD_BUCKET);
  const count = Math.ceil(padded.length / CHUNK_PLAIN); // padding guarantees >= 1
  const chunks: Uint8Array<ArrayBuffer>[] = [];
  for (let i = 0; i < count; i++) {
    const part = padded.slice(i * CHUNK_PLAIN, (i + 1) * CHUNK_PLAIN);
    chunks.push(await encryptChunk(fileKey, part, AAD.fileChunk(vaultId, id, i, i === count - 1)));
  }
  padded.fill(0);
  return {
    id,
    enc_key: await wrapKey("raw", fileKey, vaultKey, AAD.fileKey(vaultId, itemId, id)),
    enc_meta: await encryptJson(fileKey, cleanMeta({ ...meta, size: content.length }), AAD.fileMeta(vaultId, id)),
    chunks,
  };
}

export interface EncryptedFile {
  id: string;
  item_id: string;
  enc_key: Envelope;
  enc_meta: Envelope;
  chunk_count: number;
}

/** Unwrap a file's key and read its (encrypted) name, type and size. */
export async function openFileMeta(vaultKey: CryptoKey, vaultId: string, f: EncryptedFile): Promise<{ fileKey: CryptoKey; meta: FileMeta }> {
  const fileKey = await unwrapKey("raw", f.enc_key, vaultKey, AAD.fileKey(vaultId, f.item_id, f.id), { name: "AES-GCM", length: 256 }, ["decrypt"]);
  const m = await decryptJson<FileMeta>(fileKey, f.enc_meta, AAD.fileMeta(vaultId, f.id));
  if (!m || typeof m.name !== "string" || typeof m.type !== "string" || !Number.isSafeInteger(m.size) || m.size < 0) {
    throw new DecryptionError("File details are damaged.");
  }
  return { fileKey, meta: cleanMeta(m) };
}

/** Download-side: fetch every chunk, verify and decrypt it, and return the original bytes. */
export async function openFileContent(
  fileKey: CryptoKey, vaultId: string, fileId: string, chunkCount: number, meta: FileMeta,
  fetchChunk: (index: number) => Promise<Uint8Array<ArrayBuffer>>,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!Number.isInteger(chunkCount) || chunkCount < 1 || chunkCount > 64) throw new DecryptionError("File is damaged.");
  const padded = new Uint8Array(chunkCount * CHUNK_PLAIN);
  let len = 0;
  for (let i = 0; i < chunkCount; i++) {
    const plain = await decryptChunk(fileKey, await fetchChunk(i), AAD.fileChunk(vaultId, fileId, i, i === chunkCount - 1));
    padded.set(plain, len);
    len += plain.length;
  }
  const out = unpad(padded.slice(0, len));
  padded.fill(0);
  if (out.length !== meta.size) throw new DecryptionError("File size doesn't match. It may be damaged.");
  return out;
}

/** Only these types are ever shown inline (SVG and HTML are not: they can carry script). */
export const PREVIEWABLE = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
