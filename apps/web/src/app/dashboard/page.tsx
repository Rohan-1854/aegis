"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { notifyAlertsChanged, notifySignedOut } from "@/components/Nav";
import { Passkeys } from "@/components/Passkeys";
import { api, ApiError, type ActivityItem, type Me } from "@/lib/api";
import { emergencyApi, healthApi, type EmergencyAlert, type ScorePart } from "@/lib/vault/api";

const MODULES = [
  { name: "Scam Check", desc: "Check messages, links and emails", status: "live", href: "/" },
  { name: "Vault", desc: "Passwords, cards & emergency info, end-to-end encrypted", status: "live", href: "/vault" },
  { name: "Site Scan", desc: "Security report card for your website", status: "live", href: "/sites" },
  { name: "Alerts", desc: "Phone, email and Telegram alerts", status: "live", href: "/alerts" },
  { name: "Code Guard", desc: "Security check-up for a GitHub repository you control", status: "live", href: "/code" },
  { name: "AI Guard", desc: "Review and redact a prompt on this device", status: "live", href: "/ai-guard" },
  { name: "Home Net", desc: "Manual device inventory and router checklist", status: "live", href: "/vault#home-net" },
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
  const [problem, setProblem] = useState<string | null>(null);
  const [score, setScore] = useState<{ score: number; parts: ScorePart[] } | null>(null);
  const [alerts, setAlerts] = useState<EmergencyAlert[]>([]);

  useEffect(() => {
    (async () => {
      try {
        setMe(await api<Me>("/api/auth/me"));
        setActivity(await api<ActivityItem[]>("/api/audit/me"));
        setScore(await healthApi.score().catch(() => null));
        setAlerts(await emergencyApi.alerts().catch(() => []));
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) router.replace("/login");
        else setProblem("Couldn't load your dashboard. Check your connection and reload the page.");
      }
    })();
  }, [router]);

  async function passkeysChanged() {
    setMe(await api<Me>("/api/auth/me"));
    setActivity(await api<ActivityItem[]>("/api/audit/me"));
    setScore(await healthApi.score().catch(() => null));
    notifyAlertsChanged();
  }

  /** These buttons protect the account, so a failure must be said out loud. */
  async function attempt(fn: () => Promise<void>, failed: string) {
    setProblem(null);
    try {
      await fn();
    } catch {
      setProblem(failed);
    }
  }

  async function logout() {
    await api("/api/auth/logout", { method: "POST" });
    notifySignedOut();
    router.push("/");
  }

  async function deny(id: string) {
    await emergencyApi.deny(id);
    setAlerts(await emergencyApi.alerts());
    setNotice("Request denied. Your contact can't open your vault.");
  }

  async function revokeOthers() {
    const r = await api<{ revoked: number }>("/api/auth/sessions/revoke-others", { method: "POST" });
    setNotice(r.revoked ? `Signed out of ${r.revoked} other session(s).` : "No other active sessions.");
    setActivity(await api<ActivityItem[]>("/api/audit/me"));
  }

  const problemBox = problem && <p role="alert" className="mt-6 rounded-xl bg-red-50 p-4 text-red-800">{problem}</p>;
  if (!me) return <div className="p-10 text-center text-slate-500">{problemBox || "Loading…"}</div>;

  return (
    <div className="mx-auto max-w-5xl px-4 py-10">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold">Hi, {me.display_name}</h1>
          <p className="text-slate-600">Your security at a glance.</p>
        </div>
        <button onClick={() => attempt(logout, "You are still signed in: signing out didn't work. Check your connection and try again.")} className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm hover:bg-slate-100">Sign out</button>
      </div>

      {problemBox}
      {alerts.map((a) => (
        <div key={a.id} role="alert" className="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-2xl border-2 border-red-300 bg-red-50 p-5">
          <p className="text-red-900">
            <b>⚠️ {a.contact} {a.released ? "has emergency access to your Vault." : "asked for emergency access to your Vault."}</b>
            <span className="block text-sm">
              {a.released ? "If this isn't OK, deny it now." : `They get read-only access on ${new Date(a.release_at).toLocaleString()} unless you deny.`}
            </span>
          </p>
          <button onClick={() => attempt(() => deny(a.id), "The request was NOT confirmed as denied. Check your connection and press Deny again.")} className="rounded-lg bg-red-600 px-4 py-2 font-semibold text-white hover:bg-red-500">Deny</button>
        </div>
      ))}

      <section className="mt-8 grid gap-4 sm:grid-cols-3">
        <div className="rounded-2xl bg-brand-600 p-6 text-white sm:col-span-1">
          <p className="text-sm opacity-80">Security Score</p>
          <p className="mt-2 text-5xl font-bold">{score ? score.score : "—"}<span className="text-xl opacity-70"> / 100</span></p>
          <ul className="mt-3 space-y-1 text-xs opacity-90">
            {score?.parts.map((p) => <li key={p.id}>{p.points === p.max ? "✓" : "○"} {p.label} · {p.points}/{p.max}</li>)}
          </ul>
          <p className="mt-2 text-xs opacity-70">Add your website in Site Scan to include it. Home Net does not affect scores.</p>
        </div>
        <div className="rounded-2xl border border-slate-200 bg-white p-6 sm:col-span-2">
          <p className="font-semibold">Things to do</p>
          <ul className="mt-3 space-y-2 text-sm">
            <li className="flex items-center gap-2"><span className="text-emerald-700">✓</span> Account protected by a passkey</li>
            {score?.parts.filter((p) => p.tip).map((p) => (
              <li key={p.id} className="flex items-start gap-2">
                <span className="text-amber-700">!</span>
                <span>{p.tip} <Link href={p.id === "passkeys" ? "#passkeys" : p.id === "site" ? "/sites" : "/vault"} className="text-brand-600 hover:underline">{p.id === "passkeys" ? "Go to Your passkeys →" : p.id === "site" ? "Open Site Scan →" : "Open Vault →"}</Link></span>
              </li>
            ))}
            {score && score.parts.every((p) => !p.tip) && <li className="flex items-center gap-2"><span className="text-emerald-700">✓</span> Everything we can check looks good.</li>}
            <li className="flex items-center gap-2"><span className="text-slate-500">○</span> Try Scam Check on a message you weren&apos;t sure about</li>
          </ul>
        </div>
      </section>

      <h2 className="mt-10 text-xl font-semibold">Modules</h2>
      <section className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {MODULES.map((m) => {
          const card = (
            <div className={`h-full rounded-2xl border p-5 ${m.status === "live" ? "border-brand-300 bg-white hover:shadow" : "border-slate-200 bg-slate-100 text-slate-500"}`}>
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
            <button onClick={() => attempt(revokeOthers, "Couldn't confirm that your other devices were signed out. Try again.")} className="text-sm text-brand-600 hover:underline">Sign out other devices</button>
          </div>
          {notice && <p className="mt-2 text-sm text-emerald-700">{notice}</p>}
          <ul className="mt-4 divide-y divide-slate-100 text-sm">
            {activity.map((a) => (
              <li key={a.id} className="flex justify-between gap-4 py-2">
                <span>
                  <span className={a.outcome === "failure" ? "text-red-600" : ""}>{a.description}{a.outcome === "failure" ? " (failed)" : ""}</span>
                  <span className="block text-xs text-slate-500">{describeDevice(a.user_agent)} · {a.ip}</span>
                </span>
                <time className="shrink-0 text-xs text-slate-500">{new Date(a.at).toLocaleString()}</time>
              </li>
            ))}
          </ul>
        </section>

        <Passkeys passkeys={me.passkeys} onChanged={passkeysChanged} />
      </div>
    </div>
  );
}
