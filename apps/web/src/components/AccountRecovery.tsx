"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { notifyAuthChanged } from "@/components/Nav";
import { api } from "@/lib/api";
import { recoverAccount } from "@/lib/passkey";

export function AccountRecovery({ setup = false }: { setup?: boolean }) {
  const [input, setInput] = useState("");
  const [issued, setIssued] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const router = useRouter();

  async function submit() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const result = setup
        ? await api<{ code: string }>("/api/auth/recovery/issue", { method: "POST" })
        : await recoverAccount(input);
      setIssued(result.code);
      if (!setup) notifyAuthChanged();
    } catch {
      setError(setup ? "Could not create a code. Sign in again and retry."
        : "Recovery failed. Check your account code. If you started creating a passkey, wait ten minutes before trying again.");
    } finally {
      setBusy(false);
      setInput("");
    }
  }

  const button = "rounded-lg bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-50";
  if (issued) return (
    <section className="mt-5 space-y-3 rounded-xl bg-indigo-50 p-4 text-sm">
      <h2 className="font-semibold">{setup ? "Save your account recovery code" : "Account recovered"}</h2>
      {!setup && <p>All previous passkeys and sessions have been retired. Unlock your Vault with your separate Vault recovery key, then enable fingerprint unlock with the new passkey.</p>}
      <p>Keep this new code offline. Anyone with it can take over your account. It appears only once.</p>
      <code className="block select-all break-all rounded-lg bg-white p-3 font-semibold">{issued}</code>
      <button className={button} onClick={() => {
        setIssued("");
        if (!setup) router.replace("/dashboard");
      }}>I saved the code</button>
    </section>
  );

  return (
    <details className="mt-4 text-sm">
      <summary className="cursor-pointer font-medium text-indigo-700">
        {setup ? "Account recovery code" : "Lost every passkey?"}
      </summary>
      <form className="mt-3 space-y-3" autoComplete="off" onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}>
        {setup ? <p>Generate a single-use code to regain access if you lose all passkeys. This replaces any previous code. Keep your Vault recovery key separately.</p>
          : <>
            <p>Enter your account recovery code to replace all passkeys and sign out every device. Your Vault recovery key cannot sign you in.</p>
            <label className="block">Account recovery code
              <input required type="password" autoComplete="off" spellCheck={false} maxLength={80}
                className="mt-1 w-full rounded-lg border p-2" value={input}
                onChange={(event) => setInput(event.target.value)} />
            </label>
          </>}
        {error && <p role="alert" className="text-red-700">{error}</p>}
        <button disabled={busy} className={button}>
          {busy ? "Please wait…" : setup ? "Create replacement code" : "Create a new passkey"}
        </button>
      </form>
    </details>
  );
}
