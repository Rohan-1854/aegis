"use client";

import { useState } from "react";
import { createKeys, type SetupPayload } from "@/lib/crypto/keyring";

interface Props {
  userId: string;
  username: string;
  onDone: (recoveryKey: string) => Promise<void>;
  save: (payload: SetupPayload) => Promise<unknown>;
}

export function VaultSetup({ userId, username, onDone, save }: Props) {
  const [step, setStep] = useState<"intro" | "kit" | "confirm">("intro");
  const [kit, setKit] = useState<{ payload: SetupPayload; recoveryKey: string } | null>(null);
  const [saved, setSaved] = useState(false);
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function begin() {
    setBusy(true);
    setError(null);
    try {
      setKit(await createKeys(userId)); // keys are created here, in your browser
      setStep("kit");
    } catch {
      setError("Your browser doesn't support the encryption Aegis needs. Please update it (Chrome, Edge, Firefox or Safari).");
    } finally {
      setBusy(false);
    }
  }

  function download() {
    if (!kit) return;
    const text = [
      "AEGIS EMERGENCY KIT",
      "===================",
      "",
      `Account:       ${username}`,
      `Created:       ${new Date().toLocaleString()}`,
      "",
      `Recovery key:  ${kit.recoveryKey}`,
      "",
      "This key unlocks your Aegis Vault if you lose your passkeys.",
      "Aegis does NOT have a copy and cannot reset it.",
      "Store it somewhere safe and offline (printed, in a drawer or safe).",
      "Never share it, never type it into any other website.",
    ].join("\r\n");
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "Aegis-Emergency-Kit.txt";
    a.click();
    URL.revokeObjectURL(url);
    setSaved(true);
  }

  async function finish() {
    if (!kit) return;
    const last = kit.recoveryKey.split("-").pop()!;
    if (confirm.trim().toUpperCase() !== last) {
      setError("That doesn't match the last group of your recovery key. Check your Emergency Kit.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await save(kit.payload); // only encrypted keys leave the browser
      await onDone(kit.recoveryKey);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't create your vault.");
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-xl rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
      {step === "intro" && (
        <>
          <h1 className="text-2xl font-bold">Create your Vault</h1>
          <p className="mt-3 text-slate-600">
            Keep passwords, cards, ID details and emergency info in one safe place.
          </p>
          <ul className="mt-4 space-y-2 text-sm text-slate-700">
            <li>🔒 Everything is encrypted <b>on this device</b> before it&apos;s saved.</li>
            <li>🙈 Aegis can&apos;t see your data, even if our servers were hacked.</li>
            <li>🧾 You&apos;ll get a <b>recovery key</b>. It&apos;s the only way back in if you lose your passkeys, and we can&apos;t reset it for you.</li>
          </ul>
          <button onClick={begin} disabled={busy}
            className="mt-6 w-full rounded-xl bg-brand-600 py-3 font-semibold text-white hover:bg-brand-500 disabled:opacity-50">
            {busy ? "Creating keys…" : "Create my Vault"}
          </button>
        </>
      )}

      {step === "kit" && kit && (
        <>
          <h1 className="text-2xl font-bold">Save your Emergency Kit</h1>
          <p className="mt-2 text-slate-600">This recovery key is shown <b>only once</b>. Save it before continuing.</p>
          <div id="emergency-kit" className="mt-5 rounded-xl border-2 border-dashed border-brand-300 bg-brand-50 p-5 print:border-black print:bg-white">
            <p className="text-xs font-semibold uppercase tracking-wide text-brand-700 print:text-black">Aegis Emergency Kit · {username}</p>
            <p className="mt-3 select-all break-all font-mono text-xl font-bold tracking-wider text-slate-900">{kit.recoveryKey}</p>
            <p className="mt-3 text-xs text-slate-600">Unlocks your vault if you lose your passkeys. Aegis cannot reset it. Never share it.</p>
          </div>
          <div className="mt-4 flex flex-wrap gap-3 print:hidden">
            <button onClick={download} className="rounded-xl border border-slate-300 bg-white px-4 py-2 font-medium hover:bg-slate-100">Download</button>
            <button onClick={() => { window.print(); setSaved(true); }} className="rounded-xl border border-slate-300 bg-white px-4 py-2 font-medium hover:bg-slate-100">Print</button>
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} className="h-4 w-4 accent-brand-600" />
              I wrote it down / saved it
            </label>
          </div>
          <button onClick={() => { setStep("confirm"); setError(null); }} disabled={!saved}
            className="mt-6 w-full rounded-xl bg-brand-600 py-3 font-semibold text-white hover:bg-brand-500 disabled:opacity-50 print:hidden">
            Continue
          </button>
        </>
      )}

      {step === "confirm" && kit && (
        <form onSubmit={(e) => { e.preventDefault(); finish(); }}>
          <h1 className="text-2xl font-bold">Check you saved it</h1>
          <p className="mt-2 text-slate-600">Type the <b>last 4 characters</b> of your recovery key, from your saved copy.</p>
          <input autoFocus aria-label="Last 4 characters of your recovery key" value={confirm} onChange={(e) => setConfirm(e.target.value)} maxLength={4} autoComplete="off" spellCheck={false}
            className="mt-4 w-40 rounded-lg border border-slate-300 px-3 py-2 text-center font-mono text-xl uppercase tracking-widest outline-none focus:border-brand-500" />
          <div className="mt-6 flex gap-3">
            <button type="button" onClick={() => setStep("kit")} className="rounded-xl border border-slate-300 px-4 py-3 font-medium hover:bg-slate-100">Back</button>
            <button type="submit" disabled={busy || confirm.length !== 4}
              className="flex-1 rounded-xl bg-brand-600 py-3 font-semibold text-white hover:bg-brand-500 disabled:opacity-50">
              {busy ? "Creating vault…" : "Create Vault"}
            </button>
          </div>
        </form>
      )}

      {error && <p role="alert" className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-700 print:hidden">{error}</p>}
    </div>
  );
}
