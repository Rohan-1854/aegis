/**
 * Have I Been Pwned "Pwned Passwords" with k-anonymity: only the first 5 hex characters of
 * the password's SHA-1 leave this device (via our isolated scanner, padded). The remaining
 * 35 are compared here. SHA-1 is HIBP's format, used for lookup only, never for storage.
 */
import { api } from "../api";

const cache = new Map<string, Promise<Map<string, number>>>();

async function sha1Hex(s: string): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(s)));
  return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export function parseRange(text: string): Map<string, number> {
  const m = new Map<string, number>();
  for (const line of text.split(/\r?\n/)) {
    const [suffix, count] = line.trim().split(":");
    if (suffix?.length === 35 && count) m.set(suffix, Number(count));
  }
  return m;
}

/** How many times this password appears in known breaches (0 = not found). */
export async function breachCount(password: string, fetchRange = (p: string) => api<{ range: string }>(`/api/vault/breach/${p}`)): Promise<number> {
  const hex = await sha1Hex(password);
  const prefix = hex.slice(0, 5);
  if (!cache.has(prefix)) {
    const p = fetchRange(prefix).then((r) => parseRange(r.range));
    p.catch(() => cache.delete(prefix));
    cache.set(prefix, p);
  }
  return (await cache.get(prefix)!).get(hex.slice(5)) ?? 0; // padding entries have count 0
}
