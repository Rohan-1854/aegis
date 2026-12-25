/**
 * How hard a password is to guess, in rough bits. Attackers try words, names, years, keyboard runs and
 * swaps like @ for a before anything random, so those parts count for little however long they look.
 * This is an estimate from a short list, and says nothing about whether the password has leaked.
 */
export type Strength = { label: "Weak" | "Okay" | "Strong" | "Excellent"; bits: number };

// Longest first, so "password" is found before "pass".
const COMMON = ("password passw0rd passcode welcome admin administrator login letmein iloveyou loveyou qwerty monkey dragon master sunshine "
  + "princess football cricket superman batman pokemon secret changeme default guest root user test hello shadow freedom whatever trustno "
  + "google facebook instagram whatsapp samsung iphone apple computer internet india bharat hindustan mumbai delhi bangalore bengaluru "
  + "chennai kolkata hyderabad pune krishna ganesh ganesha shiva shivam mahadev hanuman jaimatadi omsairam sairam lakshmi durga allah jesus "
  + "sachin dhoni virat kohli rohit rahul rohan priya pooja neha amit raj ravi kumar sharma singh patel gupta khan ankit arjun aditya "
  + "january february march april june july august september october november december monday friday sunday summer winter spring "
  + "mummy papa family love pass abc xyz").split(" ").sort((a, b) => b.length - a.length);
const RUNS = ["abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "01234567890"];
const ROWS = [...RUNS, ...RUNS.map(r => [...r].reverse().join(""))];
const SWAPS: Record<string, string> = { "@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t" };

/** Length of the keyboard, alphabet or repeated run starting at i, or 0 if shorter than 3. */
function runLength(s: string, i: number): number {
  let best = 1;
  while (s[i + best] === s[i]) best++;
  for (const row of ROWS) {
    const at = row.indexOf(s[i]);
    let n = at < 0 ? 0 : 1;
    while (n && i + n < s.length && at + n < row.length && s[i+n] === row[at+n]) n++;
    best = Math.max(best, n);
  }
  return best >= 3 ? best : 0;
}

export function strength(pw: string): Strength {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 20;
  const perChar = Math.log2(Math.max(pool, 1));
  // Repeating the same few characters adds little.
  const ceiling = Math.min(pw.length, new Set(pw).size * 1.5) * perChar;

  const lower = pw.toLowerCase();
  const plain = [...lower].map(c => c.length === 1 ? SWAPS[c] ?? c : c).join("");
  let bits = 0, loose = 0, guessable = false, scrap = false;
  for (let i = 0; i < pw.length;) {
    const common = COMMON.find(w => lower.startsWith(w, i) || (w.length > 3 && plain.startsWith(w, i)));
    if (common) {
      const piece = pw.slice(i, i + common.length);
      bits += 7 + (/[A-Z]/.test(piece) ? 1 : 0) + (/[^a-zA-Z]/.test(piece) ? 1 : 0);
      i += common.length; guessable = true;
      continue;
    }
    const year = /^(?:19|20)\d\d(?!\d)/.exec(pw.slice(i, i + 5));
    if (year) { bits += 6; i += 4; guessable = true; continue; }
    const run = runLength(lower, i);
    if (run) { bits += 5; i += run; guessable = true; continue; }
    // Any other pronounceable word or name: about one in 4,000 for each six letters.
    // Letters in mixed-up case (vamiUPPDaa) are not a word, however pronounceable.
    const letters = scrap ? "" : /^[a-zA-Z]+/.exec(pw.slice(i, i + 64))?.[0] ?? "";
    if (letters.length >= 4 && /^(?:[A-Z]?[a-z]{2,}(?:[A-Z][a-z]{2,})*|[A-Z]+)$/.test(letters) && !/[^aeiouy]{5}/i.test(letters)) {
      bits += 12 * Math.max(1, letters.length / 6);
      i += letters.length; guessable = true;
      continue;
    }
    scrap = /[a-zA-Z]/.test(pw[i]);  // the rest of a run that was not a word is not one either
    if (scrap) bits += perChar;
    else loose++;
    i++;
  }
  // Digits and symbols stuck onto a word are nearly always a "1" or "!" at the end.
  bits = Math.round(Math.min(ceiling, bits + loose * (guessable ? Math.min(3, perChar) : perChar)));
  const label = bits < 40 ? "Weak" : bits < 65 ? "Okay" : bits < 90 ? "Strong" : "Excellent";
  return { label, bits };
}
