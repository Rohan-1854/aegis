"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { notifyAuthChanged } from "@/components/Nav";
import { api, ApiError, type ActivityItem, type Me } from "@/lib/api";

const MODULES = [
  { name: "Scam Check", desc: "Check messages, links and emails", status: "live", href: "/" },
  { name: "Vault", desc: "Passwords, cards & emergency info, end-to-end encrypted", status: "live", href: "/vault" },
  { name: "Site Scan", desc: "Security report card for your website", status: "Phase 3" },
  { name: "Alerts", desc: "Phone, email and Telegram alerts", status: "Phase 4" },
  { name: "Code Guard", desc: "Security bot for GitHub repos", status: "Phase 5" },
  { name: "AI Guard", desc: "Firewall for AI chatbots", status: "Phase 6" },
  { name: "Home Net", desc: "Wi-Fi device monitor", status: "Phase 7" },
];

function describeDevice(ua: string | null) {
  if (!ua) return "Unknown device";
  const browser = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return `${browser}${os ? ` on ${os}` : ""}`;
}

export default function Dashboard() {
  const router = useRouter();
  const [me, setMe] = useState<Me | null>(null);
  const [activity, setActivity] = useState<ActivityItem[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        setMe(await api<Me>("/api/auth/me"));
        setActivity(await api<ActivityItem[]>("/api/audit/me"));
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) router.replace("/login");
      }
    })();
  }, [router]);

  async function logout() {
    await api("/api/auth/logout", { method: "POST" });
    notifyAuthChanged();
    router.push("/");
  }

  async function revokeOthers() {
    const r = await api<{ revoked: number }>("/api/auth/sessions/revoke-others", { method: "POST" });
    setNotice(r.revoked ? `Signed out of ${r.revoked} other session(s).` : "No other active sessions.");
    setActivity(await api<ActivityItem[]>("/api/audit/me"));
  }

  if (!me) return <p className="p-10 text-center text-slate-500">Loading…</p>;

  return (
    <div className="mx-auto max-w-5xl px-4 py-10">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold">Hi, {me.display_name}</h1>
          <p className="text-slate-600">Your security at a glance.</p>
        </div>
        <button onClick={logout} className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm hover:bg-slate-100">Sign out</button>
      </div>

      <section className="mt-8 grid gap-4 sm:grid-cols-3">
        <div className="rounded-2xl bg-indigo-600 p-6 text-white sm:col-span-1">
          <p className="text-sm opacity-80">Security Score</p>
          <p className="mt-2 text-5xl font-bold">—</p>
          <p className="mt-2 text-sm opacity-80">Your score appears once Site Scan and Vault are set up (Phase 3).</p>
        </div>
        <div className="rounded-2xl border border-slate-200 bg-white p-6 sm:col-span-2">
          <p className="font-semibold">Things to do</p>
          <ul className="mt-3 space-y-2 text-sm">
            <li className="flex items-center gap-2"><span className="text-emerald-600">✓</span> Account protected by a passkey</li>
            <li className="flex items-center gap-2">
              <span className={me.passkeys.length > 1 ? "text-emerald-600" : "text-amber-500"}>{me.passkeys.length > 1 ? "✓" : "!"}</span>
              {me.passkeys.length > 1 ? "Backup passkey added" : "Add a second passkey (e.g. your phone) so you&apos;re never locked out"}
            </li>
            <li className="flex items-center gap-2"><span className="text-slate-400">○</span> Try Scam Check on a message you weren&apos;t sure about</li>
          </ul>
        </div>
      </section>

      <h2 className="mt-10 text-xl font-semibold">Modules</h2>
      <section className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {MODULES.map((m) => {
          const card = (
            <div className={`h-full rounded-2xl border p-5 ${m.status === "live" ? "border-indigo-300 bg-white hover:shadow" : "border-slate-200 bg-slate-100 text-slate-500"}`}>
              <div className="flex items-center justify-between">
                <p className="font-semibold">{m.name}</p>
                <span className={`rounded-full px-2 py-0.5 text-xs ${m.status === "live" ? "bg-emerald-100 text-emerald-800" : "bg-slate-200"}`}>{m.status === "live" ? "Live" : m.status}</span>
              </div>
              <p className="mt-2 text-sm">{m.desc}</p>
            </div>
          );
          return m.href ? <Link key={m.name} href={m.href}>{card}</Link> : <div key={m.name}>{card}</div>;
        })}
      </section>

      <div className="mt-10 grid gap-6 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white p-6">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold">Recent activity</h2>
            <button onClick={revokeOthers} className="text-sm text-indigo-600 hover:underline">Sign out other devices</button>
          </div>
          {notice && <p className="mt-2 text-sm text-emerald-700">{notice}</p>}
          <ul className="mt-4 divide-y divide-slate-100 text-sm">
            {activity.map((a) => (
              <li key={a.id} className="flex justify-between gap-4 py-2">
                <span>
                  <span className={a.outcome === "failure" ? "text-red-600" : ""}>{a.description}{a.outcome === "failure" ? " (failed)" : ""}</span>
                  <span className="block text-xs text-slate-500">{describeDevice(a.user_agent)} · {a.ip}</span>
                </span>
                <time className="shrink-0 text-xs text-slate-500">{new Date(a.at + (a.at.endsWith("Z") || a.at.includes("+") ? "" : "Z")).toLocaleString()}</time>
              </li>
            ))}
          </ul>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-6">
          <h2 className="font-semibold">Your passkeys</h2>
          <ul className="mt-4 divide-y divide-slate-100 text-sm">
            {me.passkeys.map((p) => (
              <li key={p.id} className="py-2">
                {p.nickname}
                <span className="block text-xs text-slate-500">
                  Added {new Date(p.created_at).toLocaleDateString()} · {p.last_used_at ? `last used ${new Date(p.last_used_at).toLocaleDateString()}` : "not used yet"}
                </span>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
