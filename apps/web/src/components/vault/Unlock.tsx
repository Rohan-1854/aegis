"use client";

import { useState } from "react";

export function VaultUnlock({ onUnlock }: { onUnlock: (recoveryKey: string) => Promise<void> }) {
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onUnlock(key);
      setKey("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't unlock.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="mx-auto max-w-xl rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
      <div className="text-4xl" aria-hidden>🔒</div>
      <h1 className="mt-2 text-2xl font-bold">Your Vault is locked</h1>
      <p className="mt-2 text-slate-600">Enter the recovery key from your Emergency Kit.</p>
      <label htmlFor="rk" className="sr-only">Recovery key</label>
      <input id="rk" autoFocus value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off" spellCheck={false}
        placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
        className="mt-4 w-full rounded-lg border border-slate-300 px-3 py-3 font-mono uppercase tracking-wider outline-none focus:border-indigo-500" />
      <button type="submit" disabled={busy || key.trim().length < 32}
        className="mt-4 w-full rounded-xl bg-indigo-600 py-3 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">
        {busy ? "Unlocking…" : "Unlock"}
      </button>
      {error && <p role="alert" className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      <p className="mt-4 text-xs text-slate-500">
        Coming next: unlock with your fingerprint or face (passkey), so you&apos;ll rarely need this key.
      </p>
    </form>
  );
}
