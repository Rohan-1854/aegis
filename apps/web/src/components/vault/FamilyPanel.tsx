"use client";

import { useCallback, useEffect, useState } from "react";
import { RecoveryRequired } from "../../lib/crypto/family";
import { fingerprint } from "../../lib/crypto/core";
import type { UnlockedIdentity } from "../../lib/crypto/keyring";
import { vaultApi, type Invite, type Member, type VaultInfo } from "../../lib/vault/api";
import { makeInviteLink, rekey } from "../../lib/vault/family";

interface Props {
  vault: VaultInfo;
  name: string;
  vaultKey: CryptoKey;
  identity: UnlockedIdentity;
  onUncertain: () => void;
  onChanged: (notice?: string) => Promise<void>;
  onGone: (notice: string) => Promise<void>;
}

export function FamilyPanel({ vault, name, vaultKey, identity, onChanged, onGone, onUncertain }: Props) {
  const owner = vault.role === "owner";
  const [members, setMembers] = useState<(Member & { fp: string })[]>([]);
  const [invites, setInvites] = useState<Invite[]>([]);
  const [link, setLink] = useState<{ url: string; expiresAt: string } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [review, setReview] = useState<RecoveryRequired>();
  const [copied, setCopied] = useState(false);

  const fetchPeople = useCallback(async () => {
    const ms = await vaultApi.members(vault.id);
    return {
      members: await Promise.all(ms.map(async (m) => ({ ...m, fp: m.public_key ? await fingerprint(m.public_key) : "—" }))),
      invites: owner ? await vaultApi.invites(vault.id) : [],
    };
  }, [vault.id, owner]);

  const load = useCallback(async () => {
    const r = await fetchPeople();
    setMembers(r.members);
    setInvites(r.invites);
  }, [fetchPeople]);

  useEffect(() => {
    let live = true;
    fetchPeople().then(
      (r) => { if (live) { setMembers(r.members); setInvites(r.invites); } },
      () => { if (live) setError("Couldn't load the member list."); },
    );
    return () => { live = false; };
  }, [fetchPeople]);

  async function run(label: string, fn: () => Promise<void>) {
    setBusy(label);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(null);
    }
  }

  const invite = () => run("Creating a secure invite…", async () => {
    const r = await makeInviteLink(vault, vaultKey);
    setLink({ url: r.link, expiresAt: r.expiresAt });
    setCopied(false);
    await load();
  });

  async function copyLink() {
    if (!link) return;
    try {
      await navigator.clipboard.writeText(link.url);
      setCopied(true);
    } catch {
      setError("Couldn't copy. Select the link and copy it by hand.");
    }
  }

  const cancel = (inv: Invite) => run("Cancelling…", async () => {
    await vaultApi.cancelInvite(vault.id, inv.id);
    await load();
  });

  function removeMember(m: Member) {
    if (!window.confirm(`Revoke ${m.display_name} (@${m.username}) from "${name}" now? All invites will expire. Changes will be locked until rotation completes. Previously copied data cannot be recalled.`)) return;
    return run("Revoking access…", async () => {
      setReview(undefined);
      setLink(null);
      try {
        await vaultApi.revokeMember(vault.id, m.user_id);
        await onChanged(`Access revoked for ${m.display_name}.`);
      } catch {
        onUncertain();
      }
    });
  }

  function recover(confirmed?: RecoveryRequired) {
    return run("Checking the frozen vault…", async () => {
      setReview(undefined);
      try {
        await rekey(identity, vault, vaultKey, confirmed);
      } catch (err) {
        if (err instanceof RecoveryRequired) setReview(err);
        throw err;
      }
      await onChanged("Key rotation completed.");
    });
  }

  function leave() {
    if (!window.confirm(`Leave "${name}"? You'll lose access to everything in it.`)) return;
    return run("Leaving…", async () => {
      try {
        await vaultApi.leave(vault.id);
        await onGone(`You left "${name}".`);
      } catch {
        onUncertain();
      }
    });
  }

  function destroy() {
    if (!window.confirm(`Delete "${name}" for everyone? All its items and files will be permanently deleted. This can't be undone.`)) return;
    return run("Deleting…", async () => {
      await vaultApi.deleteVault(vault.id);
      await onGone(`"${name}" was deleted.`);
    });
  }

  return (
    <section className="mt-8 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-base font-semibold">👨‍👩‍👧 People in this vault</h2>
        {owner && !vault.needs_rotation && <button disabled={!!busy} onClick={invite} className="rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-500 disabled:opacity-50">+ Invite someone</button>}
      </div>

      {owner && vault.needs_rotation && <div className="mt-4 space-y-3 rounded-lg bg-amber-50 p-4">
        <h3 className="font-semibold">Finish securing this vault</h3>
        {!!vault.unfinished_uploads?.length && <p>Unfinished uploads will be cancelled. Upload them again after rotation. {vault.unfinished_uploads.join(", ")}</p>}
        <button disabled={!!busy} className="underline" onClick={() => recover()}>Retry key rotation</button>
        {review && <div className="space-y-2 break-words">
          <p>Reload and retry first. If authentication still fails, continuing will permanently delete all listed data.</p>
          <ul className="list-inside list-disc">
            {review.items.map(i => <li key={i.id}>Item {i.id} · version {i.version}</li>)}
            {review.files.map(f => <li key={f.id}>File {f.id} · parent {f.item_id}</li>)}
          </ul>
          <button disabled={!!busy} className="mr-4 underline" onClick={() => setReview(undefined)}>Keep frozen</button>
          <button disabled={!!busy} className="text-red-800 underline" onClick={() => {
            if (window.confirm(`Permanently delete these ${review.items.length} items and ${review.files.length} files from "${name}" and rotate keys? This cannot be undone.`)) void recover(review);
          }}>Delete listed data and rotate keys</button>
        </div>}
      </div>}

      {link && !vault.needs_rotation && (
        <div className="mt-4 rounded-xl border border-indigo-200 bg-indigo-50 p-4">
          <p className="font-medium text-indigo-900">Send this link to the person you&apos;re inviting</p>
          <p className="mt-1 text-indigo-800">Send it privately (in person, WhatsApp, SMS). It works once and expires {new Date(link.expiresAt).toLocaleDateString()}. The secret part after &quot;#&quot; never reaches our servers.</p>
          <div className="mt-3 flex gap-2">
            <input readOnly value={link.url} onFocus={(e) => e.target.select()} className="w-full rounded-lg border border-indigo-200 bg-white px-3 py-2 font-mono text-xs" />
            <button onClick={copyLink} className="whitespace-nowrap rounded-lg bg-indigo-600 px-3 text-white hover:bg-indigo-500">{copied ? "Copied ✓" : "Copy"}</button>
          </div>
          <p className="mt-2 text-xs text-indigo-700">After they accept, they get access the next time you open your vault. Aegis checks the link&apos;s secret first, so nobody else can sneak in.</p>
        </div>
      )}

      <ul className="mt-4 divide-y divide-slate-100">
        {members.map((m) => (
          <li key={m.user_id} className="flex flex-wrap items-center gap-3 py-2">
            <span className="min-w-0 flex-1">
              <span className="font-medium">{m.display_name}</span>
              {m.user_id === identity.userId && <span className="text-slate-500"> (you)</span>}
              <span className="ml-2 rounded-full bg-slate-100 px-2 py-0.5 text-xs text-slate-600">{m.role}</span>
              <span className="block text-xs text-slate-500" title="Safety code: compare it with the person, in person or on a call, to be sure it's really them.">
                Safety code <span className="font-mono">{m.fp}</span>
              </span>
            </span>
            {owner && m.role !== "owner" && (
              <button disabled={!!busy} onClick={() => removeMember(m)} className="rounded-lg border border-red-200 px-3 py-1 text-red-700 hover:bg-red-50 disabled:opacity-50">Remove</button>
            )}
          </li>
        ))}
      </ul>

      {owner && invites.length > 0 && (
        <>
          <h3 className="mt-4 text-xs font-semibold uppercase tracking-wide text-slate-500">Invites</h3>
          <ul className="mt-1 divide-y divide-slate-100">
            {invites.map((inv) => (
              <li key={inv.id} className="flex items-center justify-between gap-3 py-2">
                <span>
                  {inv.status === "accepted" ? `${inv.invitee?.display_name ?? "Someone"} accepted, being added…`
                    : inv.expired ? "Expired invite" : `Waiting to be used · expires ${new Date(inv.expires_at).toLocaleDateString()}`}
                </span>
                <button disabled={!!busy} onClick={() => cancel(inv)} className="rounded-lg border border-slate-300 px-3 py-1 hover:bg-slate-100 disabled:opacity-50">Cancel</button>
              </li>
            ))}
          </ul>
        </>
      )}

      {busy && <p role="status" className="mt-3 text-indigo-700">{busy}</p>}
      {error && <p role="alert" className="mt-3 rounded-lg bg-red-50 p-3 text-red-700">{error}</p>}

      <div className="mt-5 border-t border-slate-100 pt-4">
        {owner ? (
          <button disabled={!!busy || vault.needs_rotation} onClick={destroy} className="text-red-700 hover:underline disabled:opacity-50">Delete this family vault…</button>
        ) : (
          <button disabled={!!busy} onClick={leave} className="text-red-700 hover:underline disabled:opacity-50">Leave this vault…</button>
        )}
      </div>
    </section>
  );
}
