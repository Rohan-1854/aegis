"use client";

import { useEffect, useMemo, useState } from "react";
import { breachCount } from "@/lib/vault/breach";
import { healthApi } from "@/lib/vault/api";
import { computeHealth, type IssueKind } from "@/lib/vault/health";
import type { OpenItem } from "@/lib/vault/items";

const BADGE: Record<IssueKind, string> = {
  breached: "bg-red-100 text-red-800", reused: "bg-amber-100 text-amber-800", weak: "bg-amber-100 text-amber-800",
  expired: "bg-red-100 text-red-800", expiring: "bg-slate-100 text-slate-700",
};
const LABEL: Record<IssueKind, string> = { breached: "Breached", reused: "Reused", weak: "Weak", expired: "Expired", expiring: "Expiring" };

/** Health of the vault on screen. `report` = save the totals (numbers only) for the Security Score. */
export function HealthPanel({ items, report }: { items: OpenItem[]; report: boolean }) {
  // By password, not by item: a changed or new password has not been checked, whatever its item was before.
  const [checked, setChecked] = useState<Map<string, number> | null>(null);
  const [progress, setProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const health = useMemo(() => {
    if (!checked) return computeHealth(items, null);
    const logins = items.filter((i) => i.value.type === "login" && i.value.fields.password);
    const h = computeHealth(items, new Map(logins.map((i) => [i.id, checked.get(i.value.fields.password) ?? 0])));
    return { ...h, breach_checked: logins.every((i) => checked.has(i.value.fields.password)) };
  }, [items, checked]);

  useEffect(() => {
    if (!report) return;
    const { score, total, weak, reused, breached, expiring, breach_checked } = health;
    healthApi.save({ score, total, weak, reused, breached, expiring, breach_checked }).catch(() => {});
  }, [health, report]);

  async function check() {
    setError(null);
    const logins = items.filter((i) => i.value.type === "login" && i.value.fields.password);
    const found = new Map<string, number>();
    try {
      for (const [n, i] of logins.entries()) {
        setProgress(`Checking ${n + 1} of ${logins.length}…`);
        found.set(i.value.fields.password, await breachCount(i.value.fields.password));
      }
      setChecked(found);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Breach check isn't available right now.");
    } finally {
      setProgress(null);
    }
  }

  const color = health.score >= 80 ? "text-emerald-600" : health.score >= 50 ? "text-amber-600" : "text-red-600";
  return (
    <section className="mt-8 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-3">
          <h2 className="text-base font-semibold">🩺 Vault health</h2>
          <span className={`text-2xl font-bold ${color}`}>{health.score}</span><span className="text-slate-500">/ 100</span>
        </div>
        <button disabled={!!progress} onClick={check}
          className="rounded-lg border border-slate-300 px-3 py-1.5 hover:bg-slate-100 disabled:opacity-50">
          {progress ?? (health.breach_checked ? "Check again" : "Check for breached passwords")}
        </button>
      </div>
      <p className="mt-1 text-xs text-slate-500">
        Worked out on this device. The breach check sends only the first 5 characters of each password&apos;s
        fingerprint (SHA-1 hash), never the password, so nobody can tell which password you checked.
      </p>
      {error && <p role="alert" className="mt-3 rounded-lg bg-red-50 p-3 text-red-700">{error}</p>}
      {health.issues.length === 0 ? (
        <p className="mt-3 text-emerald-700">
          ✓ No problems found{health.breach_checked ? ", and none of your passwords appear in known breaches." : ". Run the breach check to be sure."}
        </p>
      ) : (
        <ul className="mt-3 divide-y divide-slate-100">
          {health.issues.map((x, n) => (
            <li key={`${x.itemId}:${x.kind}:${n}`} className="flex items-start gap-3 py-2">
              <span className={`mt-0.5 rounded-full px-2 py-0.5 text-xs font-medium ${BADGE[x.kind]}`}>{LABEL[x.kind]}</span>
              <span><b>{x.title}</b> · {x.text}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
