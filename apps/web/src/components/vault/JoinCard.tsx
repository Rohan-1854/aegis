"use client";

import { useEffect, useState } from "react";
import type { UnlockedIdentity } from "@/lib/crypto/keyring";
import { vaultApi, type InviteInfo } from "@/lib/vault/api";
import { acceptInvite, clearJoin } from "@/lib/vault/family";

interface Props {
  invite: { inviteId: string; secret: string };
  identity: UnlockedIdentity;
  onDone: () => void;
}

export function JoinCard({ invite, identity, onDone }: Props) {
  const [info, setInfo] = useState<InviteInfo | null>(null);
  const [state, setState] = useState<"idle" | "busy" | "sent">("idle");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    vaultApi.viewInvite(invite.inviteId).then(setInfo).catch((e) => setError(e instanceof Error ? e.message : "This invite isn't valid."));
  }, [invite.inviteId]);

  function dismiss() {
    clearJoin();
    onDone();
  }

  async function join() {
    if (!info) return;
    setState("busy");
    setError(null);
    try {
      await acceptInvite(identity, invite.inviteId, invite.secret, info.vault_id);
      clearJoin();
      setState("sent");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't accept the invite.");
      setState("idle");
    }
  }

  const unusable = info && (info.expired || info.status === "accepted" || info.status === "member");
  return (
    <div className="mb-6 rounded-2xl border border-indigo-200 bg-indigo-50 p-5">
      {state === "sent" || info?.status === "accepted_by_you" ? (
        <>
          <p className="font-semibold text-indigo-900">Request sent ✓</p>
          <p className="mt-1 text-sm text-indigo-800">
            You&apos;ll get access to {info?.inviter ?? "their"}&apos;s family vault the next time they open Aegis. It will then show up here automatically.
          </p>
          <button onClick={dismiss} className="mt-3 text-sm text-indigo-700 hover:underline">OK</button>
        </>
      ) : (
        <>
          <p className="font-semibold text-indigo-900">
            {info ? `${info.inviter} invited you to a family vault` : error ? "Invite" : "Checking invite…"}
          </p>
          {info?.status === "member" && <p className="mt-1 text-sm text-indigo-800">You&apos;re already in this vault.</p>}
          {info?.expired && <p className="mt-1 text-sm text-indigo-800">This invite has expired. Ask {info.inviter} for a new one.</p>}
          {info?.status === "accepted" && <p className="mt-1 text-sm text-indigo-800">This invite was already used by someone else.</p>}
          {info && !unusable && (
            <p className="mt-1 text-sm text-indigo-800">
              Joining lets everyone in it see and edit what&apos;s shared there. Your personal vault stays private.
            </p>
          )}
          {error && <p role="alert" className="mt-2 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
          <div className="mt-3 flex gap-3">
            {info && !unusable && (
              <button disabled={state === "busy"} onClick={join} className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">
                {state === "busy" ? "Joining…" : "Join"}
              </button>
            )}
            <button onClick={dismiss} className="rounded-lg border border-indigo-300 px-4 py-2 text-sm text-indigo-800 hover:bg-indigo-100">
              {unusable || error ? "Close" : "Not now"}
            </button>
          </div>
        </>
      )}
    </div>
  );
}
