"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { alertsApi, currentEndpoint, disablePushHere, enablePush, pushSupported, type AlertConfig, type Channel, type Severity } from "@/lib/alerts/api";

const LEVELS: { value: Severity; label: string }[] = [
  { value: "high", label: "Urgent only" },
  { value: "medium", label: "Important and urgent" },
  { value: "low", label: "Everything" },
];
const ICON = { email: "✉️", telegram: "✈️", push: "🔔" } as const;

const never = () => () => {}; // browser support doesn't change while the page is open

export function Channels() {
  // null on the server and in the first render, which must match; then the real answer.
  const push = useSyncExternalStore<boolean | null>(never, pushSupported, () => null);
  const [cfg, setCfg] = useState<AlertConfig | null>(null);
  const [list, setList] = useState<Channel[]>([]);
  const [here, setHere] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const [codes, setCodes] = useState<Record<string, string>>({});
  const [tgLink, setTgLink] = useState<string | null>(null);
  const [tgCode, setTgCode] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const [c, l, e] = await Promise.all([alertsApi.config(), alertsApi.channels(), currentEndpoint().catch(() => null)]);
    return { c, l, e };
  }, []);

  useEffect(() => {
    let live = true;
    load().then(({ c, l, e }) => {
      if (!live) return;
      setCfg(c);
      setList(l);
      setHere(e);
    }).catch(() => live && setMsg({ ok: false, text: "Couldn't load your alert settings." }));
    return () => { live = false; };
  }, [load]);

  async function refresh() {
    const { l, e } = await load();
    setList(l);
    setHere(e);
  }

  async function run(fn: () => Promise<unknown>, ok?: string) {
    setBusy(true);
    setMsg(null);
    try {
      await fn();
      await refresh();
      if (ok) setMsg({ ok: true, text: ok });
    } catch (e) {
      setMsg({ ok: false, text: e instanceof Error ? e.message : "Something went wrong." });
    } finally {
      setBusy(false);
    }
  }

  const pushHere = list.find((c) => c.type === "push" && c.endpoint && c.endpoint === here);

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-6">
      <h2 className="text-xl font-semibold">Where to send alerts</h2>
      <p className="mt-1 text-sm text-slate-600">
        Alerts always appear here in Aegis. Add places to also get them, so you hear about problems straight away.
        Messages only say what happened. They never include vault contents or other people&apos;s names.
      </p>

      {msg && <p role={msg.ok ? "status" : "alert"} className={`mt-4 rounded-lg p-3 text-sm ${msg.ok ? "bg-emerald-50 text-emerald-900" : "bg-red-50 text-red-800"}`}>{msg.text}</p>}

      <ul className="mt-5 space-y-3">
        {list.map((c) => (
          <li key={c.id} className="rounded-xl border border-slate-200 p-4">
            <div className="flex flex-wrap items-center gap-3">
              <span aria-hidden className="text-xl">{ICON[c.type]}</span>
              <div className="min-w-0 flex-1">
                <p className="break-all font-medium">
                  {c.label} {c.endpoint && c.endpoint === here && <span className="text-xs font-normal text-slate-500">(this browser)</span>}
                </p>
                <p className={`text-xs ${c.verified ? "text-emerald-700" : "text-amber-700"}`}>
                  {c.verified ? "✓ Active" : c.type === "email" ? "Waiting for a verification code" : "Off"}
                  {c.last_error && <span className="text-red-700"> · {c.last_error}</span>}
                </p>
              </div>
              <select aria-label={`Which alerts go to ${c.label}`} value={c.min_severity} disabled={busy}
                onChange={(e) => run(() => alertsApi.setLevel(c.id, e.target.value as Severity))}
                className="rounded-lg border border-slate-300 px-2 py-1 text-sm">
                {LEVELS.map((l) => <option key={l.value} value={l.value}>{l.label}</option>)}
              </select>
              <button disabled={busy} onClick={() => run(async () => {
                if (c.endpoint && c.endpoint === here) await disablePushHere();
                await alertsApi.remove(c.id);
              }, "Removed.")} className="rounded-lg border border-red-200 px-3 py-1 text-sm text-red-700 hover:bg-red-50">Remove</button>
            </div>
            {c.type === "email" && !c.verified && (
              <form className="mt-3 flex flex-wrap items-center gap-2" onSubmit={(e) => {
                e.preventDefault();
                run(() => alertsApi.verify(c.id, codes[c.id] ?? ""), "Email address verified.");
              }}>
                <input inputMode="numeric" autoComplete="one-time-code" maxLength={10} placeholder="10-digit code" aria-label="Verification code"
                  value={codes[c.id] ?? ""} onChange={(e) => setCodes({ ...codes, [c.id]: e.target.value.replace(/\D/g, "") })}
                  className="w-36 rounded-lg border border-slate-300 px-3 py-1.5 tracking-widest" />
                <button disabled={busy || (codes[c.id] ?? "").length !== 10} className="rounded-lg bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-50">Verify</button>
                <button type="button" disabled={busy} onClick={() => run(() => alertsApi.resend(c.id), "A new code is on its way. Use the newest email.")}
                  className="text-sm text-brand-700 hover:underline">Send a new code</button>
              </form>
            )}
          </li>
        ))}
        {!list.length && <li className="text-sm text-slate-500">No places added yet.</li>}
      </ul>

      <div className="mt-6 grid gap-4 md:grid-cols-3">
        <div className="rounded-xl bg-slate-50 p-4">
          <p className="font-medium">🔔 This browser or phone</p>
          <p className="mt-1 text-xs text-slate-600">Pop-up notifications, even when Aegis isn&apos;t open.</p>
          {push === false ? <p className="mt-3 text-xs text-slate-500">Not supported here. On iPhone, add Aegis to your Home Screen first.</p>
            : pushHere ? <p className="mt-3 text-sm text-emerald-700">✓ On for this browser</p>
            : <button disabled={busy || !cfg || !push} onClick={() => run(() => enablePush(cfg!.push_key), "Notifications are on for this browser.")}
                className="mt-3 rounded-lg bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-50">Turn on</button>}
        </div>
        <form className="rounded-xl bg-slate-50 p-4" onSubmit={(e) => {
          e.preventDefault();
          run(async () => { await alertsApi.addEmail(email); setEmail(""); }, "Your 10-digit verification code is queued. Use the newest email if delivery is delayed.");
        }}>
          <p className="font-medium">✉️ Email</p>
          <p className="mt-1 text-xs text-slate-600">We send a code to check the address is yours.</p>
          {cfg && !cfg.email ? <p className="mt-3 text-xs text-slate-500">Email isn&apos;t set up on this server yet.</p> : (
            <div className="mt-3 flex gap-2">
              <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" aria-label="Email address"
                className="min-w-0 flex-1 rounded-lg border border-slate-300 px-2 py-1.5 text-sm" />
              <button disabled={busy} className="rounded-lg bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-50">Add</button>
            </div>
          )}
        </form>
        <div className="rounded-xl bg-slate-50 p-4">
          <p className="font-medium">✈️ Telegram</p>
          <p className="mt-1 text-xs text-slate-600">Messages from the Aegis bot.</p>
          {cfg && !cfg.telegram ? <p className="mt-3 text-xs text-slate-500">Telegram isn&apos;t set up on this server yet.</p>
            : tgLink ? (
              <p className="mt-3 text-sm">
                <a href={tgLink} target="_blank" rel="noopener noreferrer" className="font-medium text-brand-700 hover:underline">Open Telegram and press Start →</a>
                <span className="my-2 block text-xs text-slate-600">Open the link within 15 minutes. Enter the code from your private chat within 10 minutes of receiving it.</span>
                <input aria-label="Telegram confirmation code" inputMode="numeric" autoComplete="one-time-code"
                  placeholder="8-digit code" maxLength={8} value={tgCode}
                  onChange={(e) => setTgCode(e.target.value.replace(/[^0-9]/g, ""))}
                  className="w-32 rounded-lg border bg-white px-3 py-2" />
                <button type="button" disabled={busy || tgCode.length !== 8} onClick={() => run(async () => {
                  await alertsApi.confirmTelegram(tgCode);
                  setTgCode("");
                  setTgLink(null);
                }, "Telegram connected.")} className="ml-2 rounded-lg bg-slate-900 px-3 py-2 text-white disabled:opacity-50">Confirm</button>
                <button type="button" disabled={busy} onClick={() => run(async () => {
                  setTgLink((await alertsApi.telegramLink()).link);
                  setTgCode("");
                })} className="mt-2 block text-xs underline">Get a new link</button>
              </p>
            ) : <button disabled={busy || !cfg} onClick={() => run(async () => setTgLink((await alertsApi.telegramLink()).link))}
                className="mt-3 rounded-lg bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-50">Connect</button>}
        </div>
      </div>

      <button disabled={busy} onClick={() => run(() => alertsApi.test(), "Test alert sent. It should arrive within a few seconds.")}
        className="mt-5 rounded-lg border border-slate-300 px-4 py-2 text-sm hover:bg-slate-100 disabled:opacity-50">Send a test alert</button>
    </section>
  );
}
