"use client";

import { useEffect, useState } from "react";
import type { UnlockedIdentity } from "@/lib/crypto/keyring";
import { emergencyApi } from "@/lib/vault/api";
import { acceptEmergency } from "@/lib/vault/emergency";
import { clearJoin } from "@/lib/vault/family";

export function EmergencyJoinCard({ link, identity, onDone }: { link: { grantId: string; secret: string }; identity: UnlockedIdentity; onDone: () => void }) {
  const [info, setInfo] = useState<{ owner: string; wait_hours: number; expired: boolean; status: string } | null>(null);
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    emergencyApi.viewInvite(link.grantId).then(setInfo, (e) => setError(e instanceof Error ? e.message : "This invite isn't valid."));
  }, [link.grantId]);

  const close = () => { clearJoin(); onDone(); };

  async function accept() {
    setBusy(true);
    setError(null);
    try {
      await acceptEmergency(identity, link.grantId, link.secret);
      clearJoin();
      setSent(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't accept.");
    } finally {
      setBusy(false);
    }
  }

  const usable = info && !info.expired && info.status === "invited";
  return (
    <div className="mb-6 rounded-2xl border border-amber-200 bg-amber-50 p-5 text-sm">
      {sent || info?.status === "accepted_by_you" ? (
        <>
          <p className="font-semibold text-amber-900">You&apos;re now {info?.owner ?? "their"}&apos;s emergency contact ✓</p>
          <p className="mt-1 text-amber-800">It becomes active the next time they open Aegis. You&apos;ll find it under &quot;People who trust you&quot;.</p>
          <button onClick={close} className="mt-3 text-amber-800 hover:underline">OK</button>
        </>
      ) : (
        <>
          <p className="font-semibold text-amber-900">{info ? `${info.owner} wants you as their emergency contact` : error ? "Emergency contact invite" : "Checking invite…"}</p>
          {usable && (
            <p className="mt-1 text-amber-800">
              If something happens to {info.owner}, you can ask to see their vault. They&apos;ll be told and can say no; if they
              don&apos;t answer within {info.wait_hours} hours, you get read-only access. Nothing is shared until then.
            </p>
          )}
          {info && !usable && <p className="mt-1 text-amber-800">This invite was already used or has expired.</p>}
          {error && <p role="alert" className="mt-2 rounded-lg bg-red-50 p-3 text-red-700">{error}</p>}
          <div className="mt-3 flex gap-3">
            {usable && <button disabled={busy} onClick={accept} className="rounded-lg bg-amber-600 px-4 py-2 font-semibold text-white hover:bg-amber-500 disabled:opacity-50">{busy ? "Accepting…" : "Accept"}</button>}
            <button onClick={close} className="rounded-lg border border-amber-300 px-4 py-2 text-amber-900 hover:bg-amber-100">{usable ? "Not now" : "Close"}</button>
          </div>
        </>
      )}
    </div>
  );
}
