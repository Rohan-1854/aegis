"use client";

import { useCallback, useEffect, useState } from "react";
import { emergencyApi, type MyGrant } from "@/lib/vault/api";
import { makeContactLink } from "@/lib/vault/emergency";

const WAITS = [24, 48, 72, 168];
const waitText = (h: number) => (h % 24 === 0 ? `${h / 24} day${h === 24 ? "" : "s"}` : `${h} hours`);

export function EmergencyPanel({ vaultKey }: { vaultKey: CryptoKey }) {
  const [grants, setGrants] = useState<MyGrant[]>([]);
  const [wait, setWait] = useState(48);
  const [link, setLink] = useState<{ url: string; expiresAt: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => setGrants(await emergencyApi.mine()), []);
  useEffect(() => {
    let live = true;
    emergencyApi.mine().then((g) => { if (live) setGrants(g); }, () => {});
    return () => { live = false; };
  }, []);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
      await reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  const add = () => run(async () => {
    const r = await makeContactLink(vaultKey, wait);
    setLink({ url: r.link, expiresAt: r.expiresAt });
  });

  return (
    <section className="mt-8 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
      <h2 className="text-base font-semibold">🆘 Emergency access</h2>
      <p className="mt-1 text-slate-600">
        Let someone you trust open this vault if something happens to you. They ask for access, you&apos;re told
        straight away and can say no. Only if you don&apos;t respond within the waiting time do they get in, and only to read.
      </p>

      <ul className="mt-4 divide-y divide-slate-100">
        {grants.map((g) => (
          <li key={g.id} className="flex flex-wrap items-center gap-3 py-2">
            <span className="min-w-0 flex-1">
              <b>{g.contact?.display_name ?? "Invite link"}</b>
              <span className="text-slate-500"> · waiting time {waitText(g.wait_hours)}</span>
              <span className="block text-xs">
                {g.status === "invited" && (g.invite_expired ? "Invite expired" : "Waiting for them to open the link")}
                {g.status === "accepted" && "Accepted, being set up…"}
                {g.status === "active" && <span className="text-emerald-700">✓ Ready. They can ask for access if needed.</span>}
                {g.status === "requested" && (
                  <span className="font-semibold text-red-700">
                    ⚠️ Asked for access. They get in on {new Date(g.release_at!).toLocaleString()} unless you deny.
                  </span>
                )}
                {g.status === "released" && <span className="font-semibold text-red-700">Has access to this vault (read-only).</span>}
              </span>
            </span>
            {(g.status === "requested" || g.status === "released") && (
              <button disabled={busy} onClick={() => run(() => emergencyApi.deny(g.id).then(() => {}))}
                className="rounded-lg bg-red-600 px-3 py-1 font-medium text-white hover:bg-red-500 disabled:opacity-50">Deny</button>
            )}
            <button disabled={busy} onClick={() => {
              if (window.confirm(`Remove ${g.contact?.display_name ?? "this invite"} as an emergency contact?`)) run(() => emergencyApi.revoke(g.id));
            }} className="rounded-lg border border-slate-300 px-3 py-1 hover:bg-slate-100 disabled:opacity-50">Remove</button>
          </li>
        ))}
      </ul>

      {grants.length < 3 && (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <label htmlFor="wait" className="text-slate-600">Waiting time</label>
          <select id="wait" value={wait} onChange={(e) => setWait(Number(e.target.value))} className="rounded-lg border border-slate-300 px-2 py-1.5">
            {WAITS.map((h) => <option key={h} value={h}>{waitText(h)}</option>)}
          </select>
          <button disabled={busy} onClick={add} className="rounded-lg bg-brand-600 px-3 py-1.5 font-medium text-white hover:bg-brand-500 disabled:opacity-50">
            + Add trusted contact
          </button>
        </div>
      )}

      {link && (
        <div className="mt-4 rounded-xl border border-brand-200 bg-brand-50 p-4">
          <p className="font-medium text-brand-900">Send this link to your trusted contact</p>
          <p className="mt-1 text-brand-800">They need an Aegis account. The link works once and expires {new Date(link.expiresAt).toLocaleDateString()}.</p>
          <input readOnly value={link.url} onFocus={(e) => e.target.select()} className="mt-2 w-full rounded-lg border border-brand-200 bg-white px-3 py-2 font-mono text-xs" />
          <button onClick={() => navigator.clipboard.writeText(link.url).catch(() => {})} className="mt-2 rounded-lg bg-brand-600 px-3 py-1 text-white hover:bg-brand-500">Copy</button>
        </div>
      )}
      {error && <p role="alert" className="mt-3 rounded-lg bg-red-50 p-3 text-red-700">{error}</p>}
      <p className="mt-4 text-xs text-slate-500">
        The waiting time is enforced by our server. It can&apos;t read your vault, but a hacked server could release access early.
        Requests show on your dashboard and here, and go to any email, Telegram or phone alerts you turned on under Alerts.
      </p>
    </section>
  );
}
