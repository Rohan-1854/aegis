export const INPUT_LIMIT = 16384;
export type Finding = { start: number; end: number; category: string; line: number };
export type Review = { findings: Finding[] } | { error: string };

const labels = ["password", "api_key", "token", "secret", "client_secret", "passwd",
  "pwd", "apikey", "api-key", "access_token", "private_key", "secret_key", "access_key",
  "passphrase", "passcode", "otp", "cvv", "pin"];
// Words that follow "password is" without being one.
const notValues = ["not", "a", "the", "to", "in", "on", "no", "too", "now", "required", "wrong", "incorrect", "invalid", "missing",
  "needed", "weak", "expired", "stored", "being", "never", "always", "empty", "optional"];
const upiHandles = ["okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm", "ptyes", "ptsbi", "pthdfc", "ptaxis",
  "upi", "apl", "yapl", "sbi", "hdfcbank", "icici", "axisbank", "kotak", "airtel", "fam", "jio"];
const prefixes = ["ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_"];
// OpenAI and Anthropic, Stripe, Slack, Google, GitLab, Hugging Face, npm.
const formats: [string, number][] = [["sk-", 20], ["sk_live_", 10], ["sk_test_", 10], ["rk_live_", 10], ["whsec_", 10], ["xoxb-", 10],
  ["xoxp-", 10], ["xapp-", 10], ["AIza", 30], ["glpat-", 16], ["hf_", 20], ["npm_", 20]];
const digit = (c: string) => c >= "0" && c <= "9";
const upper = (c: string) => c >= "A" && c <= "Z";
const letter = (c: string) => upper(c) || (c >= "a" && c <= "z");
const word = (c: string) => letter(c) || digit(c) || c === "_";
const space = (c: string) => c === " " || c === "\t";
const credential = "Known credential format";

type Add = (start: number, end: number, category: string) => void;

// Adjacent @ signs bound both scans. Each character is visited at most twice.
function emails(s: string, add: Add) {
  for (let at = 0; at < s.length; at++) {
    if (s[at] !== "@") continue;
    let start = at;
    while (start && (word(s[start-1]) || ".+-".includes(s[start-1]))) start--;
    let end = at + 1, dots = 0, label = end;
    while (end < s.length) {
      const c = s[end];
      if (c === "." && end > label) {
        dots++;
        label = end + 1;
      } else if (!letter(c) && !digit(c) && c !== "-") break;
      end++;
    }
    if (end === label) { dots--; end--; }
    if (start < at && dots > 0) add(start, end, "Email-like text");
    else if (start < at && upiHandles.includes(s.slice(at+1, Math.min(end, at+13)).toLowerCase())) add(start, end, "UPI ID");
  }
}

// DB_PASSWORD, client-secret and dbPassword all end in a label.
function isLabel(raw: string, before: string) {
  const key = raw.toLowerCase();
  if (labels.some(k => {
    if (!key.endsWith(k)) return false;
    const at = key.length - k.length;
    return !at || "-_".includes(raw[at-1]) || (upper(raw[at]) && !upper(raw[at-1]));
  })) return true;
  return (key === "key" && ["api", "access", "private", "secret", "security"].includes(before))
    || (key === "phrase" && ["seed", "recovery", "secret"].includes(before));
}

function labelled(s: string, add: Add) {
  let before = "";
  for (let i = 0; i < s.length; i++) {
    if (!(letter(s[i]) || s[i] === "_") || word(s[i-1])) continue;
    const start = i;
    while (word(s[i]) || s[i] === "-") i++;
    const end = i, raw = s.slice(start, end), previous = before;
    before = raw.length < 12 ? raw.toLowerCase() : "";
    if (isLabel(raw, previous)) {
      if (s[i] === '"' || s[i] === "'") i++;  // "password": "..."
      while (space(s[i])) i++;
      if (s[i] === "=" || s[i] === ":") {
        i++;
        while (space(s[i])) i++;
        if (i < s.length) add(i, s.length, "Labelled secret");
        return;
      }
      // "my password is hunter2": only the next word, because the rest is usually ordinary text.
      if (i > end && s.slice(i, i+2).toLowerCase() === "is" && (space(s[i+2]) || s[i+2] === ":")) {
        i += 2;
        while (space(s[i]) || s[i] === ":") i++;
        const from = i;
        while (i < s.length && !space(s[i])) i++;
        if (i > from && !(i - from < 12 && notValues.includes(s.slice(from, i).toLowerCase()))) add(from, i, "Labelled secret");
      } else i = end;
    }
    i--;
  }
}

function luhn(d: string) {
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = +d[d.length-1-i];
    if (i % 2 && (n *= 2) > 9) n -= 9;
    sum += n;
  }
  return sum % 10 === 0;
}

// Aadhaar's check digit (Verhoeff): multiplication in the dihedral group of order 10.
function verhoeff(d: string) {
  const times = (a: number, b: number) =>
    a < 5 ? (b < 5 ? (a+b) % 5 : 5 + (a+b) % 5) : (b < 5 ? 5 + (a-b+5) % 5 : (a-b+5) % 5);
  const shift = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4];
  let c = 0;
  for (let i = 0; i < d.length; i++) {
    let n = +d[d.length-1-i];
    for (let k = i % 8; k; k--) n = shift[n];
    c = times(c, n);
  }
  return c === 0;
}

function numberKind(d: string, plus: boolean) {
  const mobile = d[d.length-10] >= "6";
  if (plus && d.length >= 8 && d.length <= 15) return "Phone-like number";
  if (mobile && (d.length === 10 || (d.length === 11 && d[0] === "0") || (d.length === 12 && d.startsWith("91")))) return "Phone-like number";
  if (d.length === 12 && d[0] >= "2" && verhoeff(d)) return "Aadhaar-like number";
  if (d.length >= 13 && d.length <= 19 && d[0] >= "2" && d[0] <= "6" && luhn(d)) return "Card-like number";
}

// Digits may be grouped by single spaces or hyphens. From each group at most 19 digits are tried.
function numbers(s: string, add: Add) {
  for (let i = 0; i < s.length; i++) {
    if (!digit(s[i])) continue;
    const joined = word(s[i-1]) || (s[i-1] === "." && digit(s[i-2]));
    const groups: { start: number; end: number }[] = [];
    for (;;) {
      const start = i;
      while (digit(s[i])) i++;
      groups.push({ start, end: i });
      if ((s[i] === " " || s[i] === "-") && digit(s[i+1])) i++;
      else break;
    }
    if (word(s[i])) groups.pop();  // 12ab is not a number
    for (let g = joined ? 1 : 0; g < groups.length; g++) {
      const plus = s[groups[g].start-1] === "+";
      const ends: { group: number; digits: string }[] = [];
      let digits = "";
      for (let h = g; h < groups.length && digits.length + groups[h].end - groups[h].start <= 19; h++) {
        digits += s.slice(groups[h].start, groups[h].end);
        ends.push({ group: h, digits });
      }
      for (const { group, digits: d } of ends.reverse()) {
        const kind = numberKind(d, plus);
        if (!kind) continue;
        add(groups[g].start - (plus ? 1 : 0), groups[group].end, kind);
        g = group;
        break;
      }
    }
  }
}

// Indian PAN: five capitals (the fourth is the holder type), four digits, one capital.
function pans(s: string, add: Add) {
  for (let i = 0; i + 10 <= s.length; i++) {
    if (!upper(s[i]) || word(s[i-1]) || word(s[i+10])) continue;
    let ok = "PCHABGJLFT".includes(s[i+3]) && upper(s[i+9]);
    for (let k = 0; ok && k < 9; k++) ok = k < 5 ? upper(s[i+k]) : digit(s[i+k]);
    if (ok) add(i, i + 10, "PAN-like number");
  }
}

// https://name:password@host
function links(s: string, add: Add) {
  for (let i = s.indexOf("://"); i >= 0; i = s.indexOf("://", i)) {
    const start = i += 3;
    let colon = false;
    while (i < s.length && !space(s[i]) && !"/@\"'".includes(s[i])) colon = s[i++] === ":" || colon;
    if (s[i] === "@" && colon) add(start, i, "Password in a link");
  }
}

// Key formats that need a boundary before them and a minimum length after.
function keys(s: string, add: Add) {
  const part = (c: string) => word(c) || c === "-";
  for (let i = 0; i < s.length; i++) {
    if (part(s[i-1])) continue;
    const format = formats.find(([p]) => s.startsWith(p, i));
    const jwt = s.startsWith("eyJ", i);
    if (!format && !jwt) continue;
    const start = i;
    let dots = 0;
    while (part(s[i]) || (jwt && s[i] === ".")) if (s[i++] === ".") dots++;
    if (jwt ? dots >= 2 && i - start >= 20 : i - start - format![0].length >= format![1]) add(start, i, credential);
    i--;
  }
}

function tokens(s: string, add: Add) {
  for (let i = 0; i < s.length; i++) {
    // A copied credential may be joined to surrounding text without a delimiter.
    const prefix = prefixes.find(p => s.startsWith(p, i));
    if (prefix && word(s[i + prefix.length])) {
      let end = i + prefix.length;
      while (word(s[end]) || (prefix === "ghs_" && (s[end] === "." || s[end] === "-"))) end++;
      add(i, end, credential);
      i = end - 1;
    } else if (!word(s[i-1]) && (s.startsWith("AKIA", i) || s.startsWith("ASIA", i))) {
      let end = i + 4;
      while (upper(s[end]) || digit(s[end])) end++;
      if (end - i >= 16) add(i, end, credential);
      i = end - 1;
    }
  }
}

export function review(text: string): Review {
  if (text.length > INPUT_LIMIT) return { error: "Review at most 16,384 UTF-16 units at once." };
  if (!text.trim()) return { error: "Enter some text to review." };
  const hits: Finding[] = [];
  let pem: { marker: string; hit: Finding } | undefined;
  let line = 1;
  for (let offset = 0; offset < text.length;) {
    let end = offset;
    while (end < text.length && text[end] !== "\r" && text[end] !== "\n") end++;
    const s = text.slice(offset, end);
    const add: Add = (start, stop, category) => {
      if (hits.length <= 100) hits.push({ start: offset + start, end: offset + stop, category, line });
    };
    if (pem) {
      if (s === pem.marker) {
        pem.hit.end = end;
        pem = undefined;
      }
    } else if (s.startsWith("-----BEGIN ") && s.endsWith("PRIVATE KEY-----") && s[11] !== " ") {
      const hit = { start: offset, end: text.length, category: credential, line };
      // One block per opening line. The shared line-end cap below includes it.
      hits.push(hit);
      pem = { marker: "-----END " + s.slice(11), hit };
    } else {
      emails(s, add);
      labelled(s, add);
      tokens(s, add);
      keys(s, add);
      links(s, add);
      numbers(s, add);
      pans(s, add);
    }
    if (hits.length > 100) return { error: "More than 100 matches. Review a smaller excerpt." };
    offset = end + (text[end] === "\r" && text[end+1] === "\n" ? 2 : 1);
    line++;
  }
  const findings: Finding[] = [];
  for (const hit of hits.sort((a, b) => a.start - b.start)) {
    const last = findings.at(-1);
    if (last && hit.start < last.end) {
      last.end = Math.max(last.end, hit.end);
      if (last.category !== hit.category) last.category = "Overlapping matches";
    } else findings.push(hit);
  }
  return { findings };
}
