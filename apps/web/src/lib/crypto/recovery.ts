/**
 * Recovery key: 128 random bits + 32-bit checksum, shown as 8 groups of 4
 * Crockford base32 characters (no I, L, O, U, so it's easy to read and type).
 *   e.g.  7KQ2-M9XD-...-R4TW
 * High entropy means a fast KDF (HKDF) is enough; no password stretching needed.
 */
import { DecryptionError, hkdfKey } from "./core";

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function base32(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function unbase32(s: string): Uint8Array<ArrayBuffer> {
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const ch of s) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) throw new RecoveryKeyFormatError();
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export class RecoveryKeyFormatError extends Error {
  constructor() {
    super("That doesn't look like your recovery key. Check for typos: it has 8 groups of 4 characters.");
    this.name = "RecoveryKeyFormatError";
  }
}

async function checksum(key: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", key)).slice(0, 4);
}

export async function generateRecoveryKey(): Promise<{ display: string; bytes: Uint8Array<ArrayBuffer> }> {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const full = new Uint8Array(20);
  full.set(bytes);
  full.set(await checksum(bytes), 16);
  const s = base32(full); // 160 bits -> exactly 32 chars
  return { display: s.match(/.{4}/g)!.join("-"), bytes };
}

/** Accepts sloppy input: lowercase, spaces, missing dashes, O/I/L confusions. */
export async function parseRecoveryKey(input: string): Promise<Uint8Array<ArrayBuffer>> {
  const s = input.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (s.length !== 32) throw new RecoveryKeyFormatError();
  const full = unbase32(s);
  const key = full.slice(0, 16);
  const sum = await checksum(key);
  if (!sum.every((b, i) => b === full[16 + i])) throw new RecoveryKeyFormatError();
  return key;
}

export function recoveryKek(keyBytes: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  if (keyBytes.length !== 16) throw new DecryptionError("Invalid recovery key.");
  return hkdfKey(keyBytes, salt, "aegis/v1/unlock/recovery", ["wrapKey", "unwrapKey"]);
}
