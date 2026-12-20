export const INPUT_LIMIT = 16384;
export type Finding = { start: number; end: number; category: string; line: number };
export type Review = { findings: Finding[] } | { error: string };

const labels = ["password", "api_key", "token", "secret", "client_secret", "passwd",
  "pwd", "apikey", "api-key", "access_token", "private_key"];
const prefixes = ["ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_"];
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
  }
}

function labelled(s: string, add: Add) {
  for (let i = 0; i < s.length; i++) {
    if (!letter(s[i]) || word(s[i-1])) continue;
    const start = i;
    while (word(s[i]) || s[i] === "-") i++;
    // Check each candidate after a hyphen too, without folding Unicode offsets.
    const key = s.slice(start, i).toLowerCase();
    if (!labels.some(k => key === k || key.endsWith("-" + k))) continue;
    while (space(s[i])) i++;
    if (s[i] !== "=" && s[i] !== ":") { i--; continue; }
    i++;
    while (space(s[i])) i++;
    if (i < s.length) add(i, s.length, "Labelled secret");
    return;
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
