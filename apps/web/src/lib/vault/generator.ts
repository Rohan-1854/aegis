const LOWER = "abcdefghijkmnopqrstuvwxyz"; // no l
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"; // no I, O
const DIGITS = "23456789"; // no 0, 1
const SYMBOLS = "!@#$%^&*-_=+?";

/** Unbiased random index in [0, n) using rejection sampling. */
function randomIndex(n: number): number {
  const limit = Math.floor(0x1_0000_0000 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

export interface GenOptions {
  length: number;
  symbols: boolean;
}

/** Strong random password with at least one of each enabled character class. */
export function generatePassword({ length, symbols }: GenOptions = { length: 20, symbols: true }): string {
  const sets = [LOWER, UPPER, DIGITS, ...(symbols ? [SYMBOLS] : [])];
  const all = sets.join("");
  const len = Math.max(length, sets.length);
  const chars = sets.map((s) => s[randomIndex(s.length)]);
  while (chars.length < len) chars.push(all[randomIndex(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

/** Rough strength estimate for feedback (bits of entropy for random-looking strings). */
export function strength(pw: string): { label: "Weak" | "Okay" | "Strong" | "Excellent"; bits: number } {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 20;
  const unique = new Set(pw).size;
  const bits = Math.round(Math.min(pw.length, unique * 1.5) * Math.log2(Math.max(pool, 1)));
  const label = bits < 40 ? "Weak" : bits < 65 ? "Okay" : bits < 90 ? "Strong" : "Excellent";
  return { label, bits };
}
