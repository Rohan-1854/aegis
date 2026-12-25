"use client";

import { useState } from "react";
import { AccountRecovery } from "@/components/AccountRecovery";
import type { Me } from "@/lib/api";
import { addPasskey, confirmForNewPasskey, friendlyPasskeyError, removePasskey } from "@/lib/passkey";

type Step =
  | { kind: "idle" }
  | { kind: "name" }
  | { kind: "create"; ticket: Awaited<ReturnType<typeof confirmForNewPasskey>> }
  | { kind: "remove"; id: string };

const PRIMARY = "min-h-11 rounded-lg bg-brand-600 px-4 font-semibold text-white hover:bg-brand-500 disabled:opacity-50";
const PLAIN = "min-h-11 rounded-lg border border-slate-300 px-4 hover:bg-slate-100 disabled:opacity-50";

export function Passkeys({ passkeys, onChanged }: { passkeys: Me["passkeys"]; onChanged: () => Promise<void> }) {
  const [step, setStep] = useState<Step>({ kind: "idle" });
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setMessage(null);
    try {
      await fn();
    } catch (e) {
      setMessage({ ok: false, text: friendlyPasskeyError(e) });
    } finally {
      setBusy(false);
    }
  }

  async function done(text: string) {
    setStep({ kind: "idle" });
    setName("");
    setMessage({ ok: true, text });
    // The change is saved. Failing to refresh the page must not read as a failed change.
    await onChanged().catch(() => {});
  }

  const cancel = <button type="button" className={PLAIN} disabled={busy} onClick={() => { setStep({ kind: "idle" }); setMessage(null); }}>Cancel</button>;

  return (
    <section id="passkeys" className="scroll-mt-4 rounded-2xl border border-slate-200 bg-white p-6">
      <h2 className="font-semibold">Your passkeys</h2>
      <p className="mt-1 text-sm text-slate-600">Keep at least two, for example your computer and your phone, so losing one doesn&apos;t lock you out.</p>

      <ul className="mt-4 divide-y divide-slate-100 text-sm">
        {passkeys.map((p) => (
          <li key={p.id} className="py-2">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="min-w-0 break-words">
                {p.nickname}
                <span className="block text-xs text-slate-500">
                  Added {new Date(p.created_at).toLocaleDateString()} · {p.last_used_at ? `last used ${new Date(p.last_used_at).toLocaleDateString()}` : "not used yet"}
                </span>
              </span>
              {passkeys.length > 1 && step.kind === "idle" && (
                <button aria-label={`Remove ${p.nickname}`} disabled={busy} onClick={() => { setStep({ kind: "remove", id: p.id }); setMessage(null); }}
                  className="min-h-11 rounded-lg border border-red-200 px-4 text-red-700 hover:bg-red-50 disabled:opacity-50">Remove</button>
              )}
            </div>
            {step.kind === "remove" && step.id === p.id && (
              <div className="mt-2 space-y-3 rounded-xl bg-red-50 p-4">
                <p><b>Remove {p.nickname}?</b> It won&apos;t be able to sign in or open your Vault, and your other devices will be signed out. You&apos;ll confirm with a <b>different</b> passkey.</p>
                <div className="flex flex-wrap gap-3">
                  <button className="min-h-11 rounded-lg bg-red-700 px-4 font-semibold text-white hover:bg-red-600 disabled:opacity-50" disabled={busy}
                    onClick={() => run(async () => {
                      await removePasskey(p.id);
                      await done(`${p.nickname} was removed and your other devices were signed out. You can also delete it from that device's password settings.`);
                    })}>{busy ? "Waiting for your passkey…" : "Confirm and remove"}</button>
                  {cancel}
                </div>
              </div>
            )}
          </li>
        ))}
      </ul>

      <div className="mt-4 text-sm">
        {step.kind === "idle" && (
          <button className={PRIMARY} disabled={busy} onClick={() => { setStep({ kind: "name" }); setMessage(null); }}>Add a passkey</button>
        )}
        {step.kind === "name" && (
          <form className="space-y-3 rounded-xl bg-brand-50 p-4" onSubmit={(e) => {
            e.preventDefault();
            void run(async () => setStep({ kind: "create", ticket: await confirmForNewPasskey() }));
          }}>
            <label className="block font-medium" htmlFor="passkey-name">Name for the new passkey</label>
            <input id="passkey-name" autoFocus required maxLength={64} pattern=".*\S.*" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)}
              placeholder="e.g. My phone" className="min-h-11 w-full rounded-lg border border-slate-300 bg-white px-3 outline-none focus:border-brand-500" />
            <p>Step 1 of 2: confirm it&apos;s you with a passkey you already have.</p>
            <div className="flex flex-wrap gap-3">
              <button type="submit" className={PRIMARY} disabled={busy}>{busy ? "Waiting for your passkey…" : "Confirm it's me"}</button>
              {cancel}
            </div>
          </form>
        )}
        {step.kind === "create" && (
          <div className="space-y-3 rounded-xl bg-brand-50 p-4">
            <p>Step 2 of 2: create <b>{name.trim()}</b>. To put it on your phone, choose &ldquo;another device&rdquo; or &ldquo;phone&rdquo; when your browser asks where to save it.</p>
            <div className="flex flex-wrap gap-3">
              <button className={PRIMARY} disabled={busy} onClick={() => run(async () => {
                try {
                  await addPasskey(step.ticket, name);
                } catch (e) {
                  // Each confirmation can be sent once. Cancelling the prompt sends nothing, so step 2 stays open.
                  if (!(e instanceof Error && e.name === "NotAllowedError")) setStep({ kind: "name" });
                  throw e;
                }
                await done(`${name.trim()} was added. You can sign in with it now. To open your Vault with it, unlock once with your Vault recovery key.`);
              })}>{busy ? "Waiting for the new passkey…" : "Create the new passkey"}</button>
              {cancel}
            </div>
          </div>
        )}
      </div>

      {message && <p role={message.ok ? "status" : "alert"} className={`mt-4 rounded-lg p-3 text-sm ${message.ok ? "bg-emerald-50 text-emerald-800" : "bg-red-50 text-red-700"}`}>{message.text}</p>}
      <AccountRecovery setup />
    </section>
  );
}
