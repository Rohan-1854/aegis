/** Vault health, computed entirely in the browser. Only the totals are ever sent. */
import { strength } from "./strength";
import type { OpenItem } from "./items";

export type IssueKind = "breached" | "reused" | "weak" | "expired" | "expiring";

export interface Issue {
  itemId: string;
  title: string;
  kind: IssueKind;
  text: string;
}

export interface Health {
  score: number;
  total: number;
  weak: number;
  reused: number;
  breached: number;
  expiring: number;
  breach_checked: boolean;
  issues: Issue[];
}

/** Parse "MM/YY", "MM/YYYY", "YYYY-MM-DD" or "DD/MM/YYYY" into the last valid day. */
export function parseExpiry(s: string): Date | null {
  const t = s.trim();
  let m = /^(\d{1,2})\s*\/\s*(\d{2}|\d{4})$/.exec(t);
  if (m) {
    const month = Number(m[1]);
    const year = m[2].length === 2 ? 2000 + Number(m[2]) : Number(m[2]);
    return month >= 1 && month <= 12 ? new Date(year, month, 0, 23, 59, 59) : null; // end of that month
  }
  m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(t);
  if (m) return lastMoment(Number(m[1]), Number(m[2]), Number(m[3]));
  m = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$/.exec(t);
  if (m) return lastMoment(Number(m[3]), Number(m[2]), Number(m[1]));
  return null;
}

/** End of that day, or null for a day that doesn't exist (31/02, 99/99). */
function lastMoment(year: number, month: number, day: number): Date | null {
  const d = new Date(year, month - 1, day, 23, 59, 59);
  return d.getMonth() === month - 1 && d.getDate() === day ? d : null;
}

const DAY = 86_400_000;

export function computeHealth(items: OpenItem[], breaches: Map<string, number> | null, now = new Date()): Health {
  const issues: Issue[] = [];
  const logins = items.filter((i) => i.value.type === "login" && i.value.fields.password);
  const byPassword = new Map<string, OpenItem[]>();
  for (const i of logins) {
    const pw = i.value.fields.password;
    byPassword.set(pw, [...(byPassword.get(pw) ?? []), i]);
  }

  let good = 0, weak = 0, reused = 0, breached = 0, expiring = 0;
  for (const i of logins) {
    const pw = i.value.fields.password;
    let ok = true;
    const seen = breaches?.get(i.id) ?? 0;
    if (seen > 0) {
      breached++; ok = false;
      issues.push({ itemId: i.id, title: i.value.title, kind: "breached",
        text: `This password appears in ${seen.toLocaleString()} known data breach${seen === 1 ? "" : "es"}. Change it now.` });
    }
    const same = byPassword.get(pw)!;
    if (same.length > 1) {
      reused++; ok = false;
      const others = same.filter((x) => x.id !== i.id).map((x) => x.value.title);
      issues.push({ itemId: i.id, title: i.value.title, kind: "reused", text: `Same password as ${others.join(", ")}. If one site leaks, all of them are at risk.` });
    }
    if (strength(pw).label === "Weak") {
      weak++; ok = false;
      issues.push({ itemId: i.id, title: i.value.title, kind: "weak", text: "Weak password. Use the generator to make a strong one." });
    }
    if (ok) good++;
  }

  for (const i of items) {
    const raw = i.value.type === "card" ? i.value.fields.expiry : i.value.type === "id" ? i.value.fields.expiry : undefined;
    const d = raw ? parseExpiry(raw) : null;
    if (!d) continue;
    const days = Math.floor((d.getTime() - now.getTime()) / DAY);
    if (days < 0) {
      expiring++;
      issues.push({ itemId: i.id, title: i.value.title, kind: "expired", text: "Expired. Renew it and update the details here." });
    } else if (days <= 60) {
      expiring++;
      issues.push({ itemId: i.id, title: i.value.title, kind: "expiring", text: `Expires in ${days} day${days === 1 ? "" : "s"}.` });
    }
  }

  const base = logins.length ? (100 * good) / logins.length : 100;
  const score = Math.max(0, Math.round(base - 5 * expiring));
  const order: IssueKind[] = ["breached", "reused", "weak", "expired", "expiring"];
  issues.sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind));
  return { score, total: items.length, weak, reused, breached, expiring, breach_checked: breaches !== null, issues };
}
