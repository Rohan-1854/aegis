"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Channels } from "@/components/alerts/Channels";
import { notifyAlertsChanged } from "@/components/Nav";
import { ApiError } from "@/lib/api";
import { alertsApi, type Alert } from "@/lib/alerts/api";

const TONE = {
  high: "border-red-300 bg-red-50",
  medium: "border-amber-200 bg-amber-50",
  low: "border-slate-200 bg-white",
} as const;

export default function AlertsPage() {
  const router = useRouter();
  const [items, setItems] = useState<Alert[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    alertsApi.list().then(setItems).catch((e) => {
      if (e instanceof ApiError && e.status === 401) router.replace("/login?next=/alerts");
      else setError("Couldn't load your alerts. Reload the page to try again.");
    });
  }, [router]);

  async function markAll() {
    setError(null);
    try {
      await alertsApi.markRead();
    } catch {
      return setError("Couldn't mark them as read. Try again.");
    }
    setItems((l) => l?.map((a) => ({ ...a, read: true })) ?? null);
    notifyAlertsChanged();
  }

  async function open(a: Alert) {
    if (!a.read) {
      // Marking it read is a nicety: failing at that must not stop the alert from opening.
      await alertsApi.markRead([a.id]).then(notifyAlertsChanged, () => {});
    }
    router.push(a.link);
  }

  const unread = items?.filter((a) => !a.read).length ?? 0;

  return (
    <main className="mx-auto max-w-5xl px-4 py-10">
      <h1 className="text-3xl font-bold">Alerts</h1>
      <p className="mt-2 text-slate-600">Security events on your account, Vault and websites, newest first.</p>

      <section className="mt-6">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-semibold">Recent {unread > 0 && <span className="text-base font-normal text-slate-500">({unread} unread)</span>}</h2>
          {unread > 0 && <button onClick={markAll} className="text-sm text-brand-700 hover:underline">Mark all as read</button>}
        </div>
        {error && <p role="alert" className="mt-3 rounded-lg bg-red-50 p-3 text-sm text-red-800">{error}</p>}
        <ul className="mt-3 space-y-2">
          {items?.map((a) => (
            <li key={a.id}>
              <button onClick={() => open(a)} className={`w-full rounded-xl border p-4 text-left hover:shadow-sm ${TONE[a.severity]} ${a.read ? "opacity-70" : ""}`}>
                <div className="flex items-start justify-between gap-3">
                  <p className={a.read ? "font-medium" : "font-semibold"}>
                    {!a.read && <span aria-label="unread" className="mr-2 inline-block h-2 w-2 rounded-full bg-brand-600 align-middle" />}
                    {a.severity === "high" && "⚠️ "}{a.title}
                  </p>
                  <time className="shrink-0 text-xs text-slate-500">{new Date(a.at).toLocaleString()}</time>
                </div>
                <p className="mt-1 text-sm text-slate-700">{a.body}</p>
                {a.external_suppressed > 0 && (
                  <p className="mt-1 text-xs text-amber-800">Hourly limit reached. External deliveries skipped: {a.external_suppressed}</p>
                )}
              </button>
            </li>
          ))}
          {items && !items.length && (
            <li className="rounded-xl border border-dashed border-slate-300 p-6 text-center text-slate-500">
              No alerts yet. That&apos;s good news. Set up where to get them below, then <Link href="/dashboard" className="text-brand-700 hover:underline">back to the dashboard</Link>.
            </li>
          )}
        </ul>
      </section>

      <div className="mt-10"><Channels /></div>
    </main>
  );
}
