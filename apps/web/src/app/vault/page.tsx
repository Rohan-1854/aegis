"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { VaultSetup } from "@/components/vault/Setup";
import { VaultUnlock } from "@/components/vault/Unlock";
import { VaultView } from "@/components/vault/VaultView";
import { api, ApiError, type Me } from "@/lib/api";
import { DecryptionError } from "@/lib/crypto/core";
import {
  makePrfMethod, openItem, openVaultKey, sealItemUpdate, sealNewItem, unlockWithPrf, unlockWithRecoveryKey,
  type KeysResponse, type UnlockedIdentity,
} from "@/lib/crypto/keyring";
import { FileTooLargeError, MAX_FILE_BYTES, openFileContent, openFileMeta, sealFile } from "@/lib/crypto/files";
import { RecoveryKeyFormatError } from "@/lib/crypto/recovery";
import { friendlyPasskeyError, getPrfAssertion } from "@/lib/passkey";
import { vaultApi, type Usage } from "@/lib/vault/api";
import { takePendingPrf } from "@/lib/vault/handoff";
import { ITEM_TYPES, type ItemValue, type OpenFile, type OpenItem } from "@/lib/vault/items";

const AUTO_LOCK_SECONDS = 15 * 60;

type Method = KeysResponse["unlock_methods"][number];
type Notice = { tone: "ok" | "warn"; text: string } | null;

type State =
  | { kind: "loading" }
  | { kind: "setup"; me: Me }
  | { kind: "locked"; me: Me; methods: Method[] }
  | {
      kind: "unlocked"; me: Me; vaultId: string; vaultKey: CryptoKey; items: OpenItem[]; files: OpenFile[];
      usage: Usage | null; unreadable: number; methods: Method[];
    };

function isItemValue(v: unknown): v is ItemValue {
  const x = v as ItemValue;
  return !!x && typeof x.title === "string" && typeof x.fields === "object" && x.fields !== null && x.type in ITEM_TYPES;
}

const NO_PRF = "Your passkey or browser doesn't support fingerprint unlock for the Vault yet (it needs the WebAuthn PRF feature). Keep using your recovery key; nothing else changes.";

export default function VaultPage() {
  const router = useRouter();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [notice, setNotice] = useState<Notice>(null);
  const [lockIn, setLockIn] = useState(AUTO_LOCK_SECONDS);
  const lastActivity = useRef(0);

  // ---------------------------------------------------------------- open the vault once we have an identity
  const openWith = useCallback(async (me: Me, identity: UnlockedIdentity, methods: Method[]) => {
    const vault = (await vaultApi.vaults()).find((v) => v.kind === "personal");
    if (!vault) throw new Error("Vault not found.");
    const vaultKey = await openVaultKey(identity, vault.id, vault.wrapped_vk);
    const items: OpenItem[] = [];
    let unreadable = 0;
    for (const it of await vaultApi.items(vault.id)) {
      try {
        const { value, itemKey } = await openItem<unknown>(vaultKey, vault.id, it);
        if (!isItemValue(value)) throw new DecryptionError();
        items.push({ id: it.id, version: it.version, updatedAt: it.updated_at, itemKey, value });
      } catch {
        unreadable++; // tampered or corrupted: never shown, never trusted
      }
    }
    const files: OpenFile[] = [];
    for (const f of await vaultApi.files(vault.id)) {
      try {
        const { fileKey, meta } = await openFileMeta(vaultKey, vault.id, f);
        files.push({ id: f.id, itemId: f.item_id, fileKey, meta, chunkCount: f.chunk_count, createdAt: f.created_at });
      } catch {
        unreadable++;
      }
    }
    const usage = await vaultApi.usage(vault.id).catch(() => null);
    setLockIn(AUTO_LOCK_SECONDS);
    setState({ kind: "unlocked", me, vaultId: vault.id, vaultKey, items, files, usage, unreadable, methods });
  }, []);

  // ---------------------------------------------------------------- load (+ zero-tap unlock right after sign-in)
  useEffect(() => {
    (async () => {
      try {
        const me = await api<Me>("/api/auth/me");
        const keys = await vaultApi.keys();
        if (!keys.set_up) return setState({ kind: "setup", me });
        const pending = takePendingPrf(me.id);
        if (pending && keys.unlock_methods.some((m) => m.type === "prf" && m.credential_id === pending.credentialId)) {
          try {
            return await openWith(me, await unlockWithPrf(me.id, keys, pending.credentialId, pending.output), keys.unlock_methods);
          } catch {
            /* fall through to the locked screen */
          } finally {
            pending.output.fill(0);
          }
        }
        pending?.output.fill(0);
        setState({ kind: "locked", me, methods: keys.unlock_methods });
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) router.replace("/login");
      }
    })();
  }, [router, openWith]);

  // ---------------------------------------------------------------- lock + idle timer
  const lock = useCallback(() => {
    // Dropping every reference lets the CryptoKeys be garbage-collected.
    setState((s) => (s.kind === "unlocked" ? { kind: "locked", me: s.me, methods: s.methods } : s));
    setNotice(null);
  }, []);

  useEffect(() => {
    if (state.kind !== "unlocked") return;
    lastActivity.current = Date.now();
    const bump = () => { lastActivity.current = Date.now(); };
    const events = ["pointerdown", "keydown", "scroll"] as const;
    events.forEach((e) => window.addEventListener(e, bump, { passive: true }));
    const t = setInterval(() => {
      const left = AUTO_LOCK_SECONDS - Math.floor((Date.now() - lastActivity.current) / 1000);
      if (left <= 0) lock();
      else setLockIn(left);
    }, 1000);
    return () => {
      events.forEach((e) => window.removeEventListener(e, bump));
      clearInterval(t);
    };
  }, [state.kind, lock]);

  // ---------------------------------------------------------------- unlock paths
  async function enrolPasskey(me: Me, userKey: CryptoKey): Promise<Method[] | null> {
    try {
      const a = await getPrfAssertion();
      if (!a.prf) {
        setNotice({ tone: "warn", text: NO_PRF });
        return null;
      }
      await vaultApi.addPrfMethod(await makePrfMethod(me.id, userKey, a.credentialId, a.prf));
      setNotice({ tone: "ok", text: "Fingerprint / face unlock is on. Next time, unlock with one touch." });
      return (await vaultApi.keys()).unlock_methods;
    } catch (e) {
      setNotice({ tone: "warn", text: `Fingerprint unlock wasn't set up: ${friendlyPasskeyError(e)} You can try again next time you use your recovery key.` });
      return null;
    }
  }

  async function unlockRecovery(me: Me, recoveryKey: string, enrol: boolean) {
    const keys = await vaultApi.keys();
    let r;
    try {
      r = await unlockWithRecoveryKey(me.id, keys, recoveryKey, { exportableUserKey: enrol });
    } catch (e) {
      if (e instanceof RecoveryKeyFormatError) throw e;
      if (e instanceof DecryptionError) throw new Error("That recovery key doesn't match this vault.");
      throw e;
    }
    await openWith(me, r, keys.unlock_methods);
    if (enrol && r.userKey) {
      const methods = await enrolPasskey(me, r.userKey);
      if (methods) setState((s) => (s.kind === "unlocked" ? { ...s, methods } : s));
    }
  }

  async function unlockPasskey(me: Me) {
    const keys = await vaultApi.keys();
    const ids = keys.unlock_methods.filter((m) => m.type === "prf" && m.credential_id).map((m) => m.credential_id!);
    let a;
    try {
      a = await getPrfAssertion(ids);
    } catch (e) {
      throw new Error(friendlyPasskeyError(e));
    }
    if (!a.prf) throw new Error(NO_PRF);
    try {
      await openWith(me, await unlockWithPrf(me.id, keys, a.credentialId, a.prf), keys.unlock_methods);
    } catch (e) {
      if (e instanceof DecryptionError) throw new Error("This passkey couldn't unlock the Vault. Use your recovery key and set up fingerprint unlock again.");
      throw e;
    }
  }

  async function removeMethod(id: string) {
    if (!window.confirm("Turn off fingerprint / face unlock for this passkey? You can turn it on again with your recovery key.")) return;
    await vaultApi.removeUnlockMethod(id);
    const methods = (await vaultApi.keys()).unlock_methods;
    setState((s) => (s.kind === "unlocked" ? { ...s, methods } : s));
  }

  // ---------------------------------------------------------------- items
  async function create(v: ItemValue) {
    if (state.kind !== "unlocked") return;
    const sealed = await sealNewItem(state.vaultKey, state.vaultId, v);
    const saved = await vaultApi.create(state.vaultId, sealed);
    const { itemKey } = await openItem<ItemValue>(state.vaultKey, state.vaultId, saved);
    const item: OpenItem = { id: saved.id, version: saved.version, updatedAt: saved.updated_at, itemKey, value: v };
    setState((s) => (s.kind === "unlocked" ? { ...s, items: [...s.items, item] } : s));
  }

  async function update(item: OpenItem, v: ItemValue) {
    if (state.kind !== "unlocked") return;
    const next = await sealItemUpdate(item.itemKey, state.vaultId, item.id, item.version, v);
    const saved = await vaultApi.update(state.vaultId, item.id, next.version, next.data);
    setState((s) => s.kind === "unlocked"
      ? { ...s, items: s.items.map((i) => (i.id === item.id ? { ...i, version: saved.version, updatedAt: saved.updated_at, value: v } : i)) }
      : s);
  }

  async function remove(item: OpenItem) {
    if (state.kind !== "unlocked") return;
    await vaultApi.remove(state.vaultId, item.id);
    const usage = await vaultApi.usage(state.vaultId).catch(() => null);
    setState((s) => (s.kind === "unlocked"
      ? { ...s, usage, items: s.items.filter((i) => i.id !== item.id), files: s.files.filter((f) => f.itemId !== item.id) }
      : s));
  }

  // ---------------------------------------------------------------- files
  async function attach(item: OpenItem, file: File, onProgress: (done: number, total: number) => void) {
    if (state.kind !== "unlocked") return;
    if (file.size > MAX_FILE_BYTES) throw new FileTooLargeError();
    const { vaultId, vaultKey } = state;
    const content = new Uint8Array(await file.arrayBuffer());
    const sealed = await sealFile(vaultKey, vaultId, item.id, content, { name: file.name, type: file.type, size: file.size });
    content.fill(0);
    let saved;
    try {
      saved = await vaultApi.uploadFile(vaultId, item.id, sealed, onProgress);
    } catch (e) {
      vaultApi.removeFile(vaultId, sealed.id).catch(() => {}); // free the half-uploaded reservation
      throw e;
    }
    const { fileKey, meta } = await openFileMeta(vaultKey, vaultId, saved);
    const usage = await vaultApi.usage(vaultId).catch(() => null);
    const open: OpenFile = { id: saved.id, itemId: item.id, fileKey, meta, chunkCount: saved.chunk_count, createdAt: saved.created_at };
    setState((s) => (s.kind === "unlocked" ? { ...s, usage, files: [...s.files, open] } : s));
  }

  async function openFile(f: OpenFile) {
    if (state.kind !== "unlocked") throw new Error("The vault is locked.");
    const { vaultId } = state;
    return openFileContent(f.fileKey, vaultId, f.id, f.chunkCount, f.meta, (i) => vaultApi.fileChunk(vaultId, f.id, i));
  }

  async function removeFile(f: OpenFile) {
    if (state.kind !== "unlocked") return;
    await vaultApi.removeFile(state.vaultId, f.id);
    const usage = await vaultApi.usage(state.vaultId).catch(() => null);
    setState((s) => (s.kind === "unlocked" ? { ...s, usage, files: s.files.filter((x) => x.id !== f.id) } : s));
  }

  // ---------------------------------------------------------------- render
  const prfMethods = state.kind === "unlocked" || state.kind === "locked" ? state.methods.filter((m) => m.type === "prf") : [];
  return (
    <div className="mx-auto max-w-5xl px-4 py-10">
      {notice && (
        <p role="status" className={`mb-4 rounded-xl p-3 text-sm ${notice.tone === "ok" ? "bg-emerald-50 text-emerald-800" : "bg-amber-50 text-amber-800"}`}>
          {notice.text}
        </p>
      )}
      {state.kind === "loading" && <p className="text-center text-slate-500">Loading…</p>}
      {state.kind === "setup" && (
        <VaultSetup userId={state.me.id} username={state.me.username} save={vaultApi.setup}
          onDone={(rk) => unlockRecovery(state.me, rk, true)} />
      )}
      {state.kind === "locked" && (
        <VaultUnlock hasPasskeyUnlock={prfMethods.length > 0}
          onPasskey={() => unlockPasskey(state.me)}
          onRecovery={(rk, enrol) => unlockRecovery(state.me, rk, enrol)} />
      )}
      {state.kind === "unlocked" && (
        <>
          {state.unreadable > 0 && (
            <p role="alert" className="mb-4 rounded-xl bg-amber-50 p-3 text-sm text-amber-800">
              {state.unreadable} item(s) or file(s) couldn&apos;t be decrypted and were hidden. They may be damaged or tampered with.
            </p>
          )}
          <VaultView items={state.items} lockInSeconds={lockIn} onLock={lock} onCreate={create} onUpdate={update} onDelete={remove}
            files={state.files} usage={state.usage} onAttach={attach} onOpenFile={openFile} onDeleteFile={removeFile} />
          <details className="mt-8 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
            <summary className="cursor-pointer font-semibold">Unlock settings</summary>
            <ul className="mt-3 space-y-2">
              <li className="flex items-center justify-between">
                <span>🧾 Recovery key <span className="text-slate-500">(always works; keep your Emergency Kit safe)</span></span>
              </li>
              {prfMethods.length === 0 && (
                <li className="text-slate-500">Fingerprint / face unlock is off. Turn it on by locking the vault and unlocking once with your recovery key.</li>
              )}
              {prfMethods.map((m) => (
                <li key={m.id} className="flex items-center justify-between gap-4">
                  <span>👆 Passkey unlock{m.created_at ? <span className="text-slate-500"> · added {new Date(m.created_at).toLocaleDateString()}</span> : null}</span>
                  <button onClick={() => removeMethod(m.id)} className="rounded-lg border border-red-200 px-3 py-1 text-red-700 hover:bg-red-50">Turn off</button>
                </li>
              ))}
            </ul>
          </details>
        </>
      )}
    </div>
  );
}
