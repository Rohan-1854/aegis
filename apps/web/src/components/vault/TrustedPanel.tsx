"use client";

import { useEffect, useState } from "react";
import { emergencyApi, type TrustedGrant } from "@/lib/vault/api";

/** Vaults where I'm someone's emergency contact. */
export function TrustedPanel({ onOpen }: { onOpen: (g: TrustedGrant) => Promise<void> }) {
  const [grants, setGrants] = useState<TrustedGrant[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    emergencyApi.trusted().then((g) => { if (live) setGrants(g); }, () => {});
    return () => { live = false; };
  }, []);

  if (!grants.length) return null;

  async function request(g: TrustedGrant) {
    if (!window.confirm(`Ask for emergency access to ${g.owner}'s vault? ${g.owner} will be told and can deny. If they don't, you get read-only access after ${g.wait_hours} hours.`)) return;
    setError(null);
    try {
      await emergencyApi.request(g.id);
      setGrants(await emergencyApi.trusted());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't send the request.");
    }
  }

  async function open(g: TrustedGrant) {
    setError(null);
    try {
      await onOpen(g);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't open the vault.");
    }
  }

  return (
    <section className="mt-8 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
      <h2 className="text-base font-semibold">🤝 People who trust you</h2>
      <ul className="mt-3 divide-y divide-slate-100">
        {grants.map((g) => (
          <li key={g.id} className="flex flex-wrap items-center justify-between gap-3 py-2">
            <span>
              <b>{g.owner}</b>
              <span className="block text-xs text-slate-500">
                {g.status === "accepted" && "Waiting for them to finish setting you up."}
                {g.status === "active" && `You can ask for access in an emergency (waiting time ${g.wait_hours} h).`}
                {g.status === "requested" && `Requested. Available ${new Date(g.release_at!).toLocaleString()} unless they deny.`}
                {g.status === "released" && "Access released (read-only)."}
              </span>
            </span>
            {g.status === "active" && <button onClick={() => request(g)} className="rounded-lg border border-red-200 px-3 py-1 text-red-700 hover:bg-red-50">Request access</button>}
            {g.status === "released" && <button onClick={() => open(g)} className="rounded-lg bg-indigo-600 px-3 py-1 font-medium text-white hover:bg-indigo-500">Open</button>}
          </li>
        ))}
      </ul>
      {error && <p role="alert" className="mt-3 rounded-lg bg-red-50 p-3 text-red-700">{error}</p>}
    </section>
  );
}
