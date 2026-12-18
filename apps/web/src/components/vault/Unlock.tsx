"use client";

import { useState } from "react";

interface Props {
  hasPasskeyUnlock: boolean;
  onPasskey: () => Promise<void>;
  onRecovery: (recoveryKey: string, enrolPasskey: boolean) => Promise<void>;
}

export function VaultUnlock({ hasPasskeyUnlock, onPasskey, onRecovery }: Props) {
  const [mode, setMode] = useState<"passkey" | "recovery">(hasPasskeyUnlock ? "passkey" : "recovery");
  const [key, setKey] = useState("");
  const [enrol, setEnrol] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't unlock.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-xl rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
      <div className="text-4xl" aria-hidden>🔒</div>
      <h1 className="mt-2 text-2xl font-bold">Your Vault is locked</h1>

      {mode === "passkey" ? (
        <>
          <p className="mt-2 text-slate-600">Unlock with the same fingerprint, face or PIN you use to sign in.</p>
          <button onClick={() => run(onPasskey)} disabled={busy}
            className="mt-6 w-full rounded-xl bg-indigo-600 py-3 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">
            {busy ? "Waiting for your passkey…" : "Unlock with fingerprint / face"}
          </button>
          <button onClick={() => { setMode("recovery"); setError(null); }} className="mt-4 w-full text-sm text-slate-500 hover:underline">
            Use my recovery key instead
          </button>
        </>
      ) : (
        <form onSubmit={(e) => { e.preventDefault(); run(() => onRecovery(key, enrol).then(() => setKey(""))); }}>
          <p className="mt-2 text-slate-600">Enter the recovery key from your Emergency Kit.</p>
          <label htmlFor="rk" className="sr-only">Recovery key</label>
          <input id="rk" autoFocus value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off" spellCheck={false}
            placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
            className="mt-4 w-full rounded-lg border border-slate-300 px-3 py-3 font-mono uppercase tracking-wider outline-none focus:border-indigo-500" />
          <label className="mt-3 flex items-start gap-2 text-sm text-slate-700">
            <input type="checkbox" checked={enrol} onChange={(e) => setEnrol(e.target.checked)} className="mt-0.5 h-4 w-4 accent-indigo-600" />
            <span>Also set up <b>fingerprint / face unlock</b> on this device, so I won&apos;t need this key next time</span>
          </label>
          <button type="submit" disabled={busy || key.trim().length < 32}
            className="mt-4 w-full rounded-xl bg-indigo-600 py-3 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">
            {busy ? "Unlocking…" : "Unlock"}
          </button>
          {hasPasskeyUnlock && (
            <button type="button" onClick={() => { setMode("passkey"); setError(null); }} className="mt-4 w-full text-sm text-slate-500 hover:underline">
              Use fingerprint / face instead
            </button>
          )}
        </form>
      )}

      {error && <p role="alert" className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    </div>
  );
}
