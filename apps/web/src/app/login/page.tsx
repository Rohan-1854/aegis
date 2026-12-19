"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { notifyAuthChanged } from "@/components/Nav";
import { AccountRecovery } from "@/components/AccountRecovery";
import { friendlyPasskeyError, registerWithPasskey, signInWithPasskey } from "@/lib/passkey";

export default function LoginPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"signin" | "register">("signin");
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
      notifyAuthChanged();
      // Only same-site paths: never an open redirect.
      const next = new URLSearchParams(window.location.search).get("next");
      router.push(next && /^\/[a-z0-9/_-]*$/i.test(next) ? next : "/dashboard");
    } catch (e) {
      setError(friendlyPasskeyError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-md px-4 py-12">
      <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
        <h1 className="text-2xl font-bold">{mode === "signin" ? "Sign in" : "Create your account"}</h1>
        <p className="mt-2 text-sm text-slate-600">
          Aegis uses <b>passkeys</b> instead of passwords: you unlock with your fingerprint, face or phone screen lock.
        </p>

        {mode === "signin" ? (
          <button
            onClick={() => run(signInWithPasskey)}
            disabled={busy}
            className="mt-6 w-full rounded-xl bg-indigo-600 py-3 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            {busy ? "Waiting for your passkey…" : "Sign in with a passkey"}
          </button>
        ) : (
          <form
            className="mt-6 space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              run(() => registerWithPasskey(username.trim(), displayName.trim()));
            }}
          >
            <div>
              <label htmlFor="dn" className="text-sm font-medium">Your name</label>
              <input id="dn" required maxLength={64} value={displayName} onChange={(e) => setDisplayName(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 outline-none focus:border-indigo-500" />
            </div>
            <div>
              <label htmlFor="un" className="text-sm font-medium">Username</label>
              <input id="un" required pattern="[a-zA-Z0-9_.\-]{3,32}" autoComplete="username webauthn" value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 outline-none focus:border-indigo-500" />
              <p className="mt-1 text-xs text-slate-500">3–32 letters, numbers, dots, dashes or underscores.</p>
            </div>
            <button type="submit" disabled={busy}
              className="w-full rounded-xl bg-indigo-600 py-3 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">
              {busy ? "Waiting for your passkey…" : "Create account with a passkey"}
            </button>
          </form>
        )}

        {error && <p role="alert" className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}

        {mode === "signin" && <AccountRecovery />}
        <p className="mt-6 text-center text-sm text-slate-600">
          {mode === "signin" ? "New to Aegis? " : "Already have an account? "}
          <button className="font-medium text-indigo-600 hover:underline" onClick={() => { setMode(mode === "signin" ? "register" : "signin"); setError(null); }}>
            {mode === "signin" ? "Create an account" : "Sign in"}
          </button>
        </p>
      </div>
      <button onClick={() => router.push("/")} className="mt-4 w-full text-center text-sm text-slate-500 hover:underline">
        ← Back to Scam Check (no account needed)
      </button>
    </div>
  );
}
