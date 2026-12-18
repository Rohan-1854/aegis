"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { VaultSetup } from "@/components/vault/Setup";
import { VaultUnlock } from "@/components/vault/Unlock";
import { VaultView } from "@/components/vault/VaultView";
import { api, ApiError, type Me } from "@/lib/api";
import { DecryptionError } from "@/lib/crypto/core";
import {
  openItem, openVaultKey, sealItemUpdate, sealNewItem, unlockWithRecoveryKey,
} from "@/lib/crypto/keyring";
import { RecoveryKeyFormatError } from "@/lib/crypto/recovery";
import { vaultApi } from "@/lib/vault/api";
import { ITEM_TYPES, type ItemValue, type OpenItem } from "@/lib/vault/items";

const AUTO_LOCK_SECONDS = 15 * 60;

type State =
  | { kind: "loading" }
  | { kind: "setup"; me: Me }
  | { kind: "locked"; me: Me }
  | { kind: "unlocked"; me: Me; vaultId: string; vaultKey: CryptoKey; items: OpenItem[]; unreadable: number };

function isItemValue(v: unknown): v is ItemValue {
  const x = v as ItemValue;
  return !!x && typeof x.title === "string" && typeof x.fields === "object" && x.fields !== null && x.type in ITEM_TYPES;
}

export default function VaultPage() {
  const router = useRouter();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [lockIn, setLockIn] = useState(AUTO_LOCK_SECONDS);
  const lastActivity = useRef(0);

  // ---------------------------------------------------------------- load
  useEffect(() => {
    (async () => {
      try {
        const me = await api<Me>("/api/auth/me");
        const keys = await vaultApi.keys();
        setState(keys.set_up ? { kind: "locked", me } : { kind: "setup", me });
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) router.replace("/login");
      }
    })();
  }, [router]);

  // ---------------------------------------------------------------- lock
  const lock = useCallback(() => {
    // Dropping every reference lets the CryptoKeys be garbage-collected.
    setState((s) => (s.kind === "unlocked" ? { kind: "locked", me: s.me } : s));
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

  // ---------------------------------------------------------------- unlock
  async function unlock(me: Me, recoveryKey: string) {
    try {
      const keys = await vaultApi.keys();
      const identity = await unlockWithRecoveryKey(me.id, keys, recoveryKey);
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
      setLockIn(AUTO_LOCK_SECONDS);
      setState({ kind: "unlocked", me, vaultId: vault.id, vaultKey, items, unreadable });
    } catch (e) {
      if (e instanceof RecoveryKeyFormatError) throw e;
      if (e instanceof DecryptionError) throw new Error("That recovery key doesn't match this vault.");
      throw e;
    }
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
    setState((s) => (s.kind === "unlocked" ? { ...s, items: s.items.filter((i) => i.id !== item.id) } : s));
  }

  // ---------------------------------------------------------------- render
  return (
    <div className="mx-auto max-w-5xl px-4 py-10">
      {state.kind === "loading" && <p className="text-center text-slate-500">Loading…</p>}
      {state.kind === "setup" && (
        <VaultSetup userId={state.me.id} username={state.me.username} save={vaultApi.setup}
          onDone={(rk) => unlock(state.me, rk)} />
      )}
      {state.kind === "locked" && <VaultUnlock onUnlock={(rk) => unlock(state.me, rk)} />}
      {state.kind === "unlocked" && (
        <>
          {state.unreadable > 0 && (
            <p role="alert" className="mb-4 rounded-xl bg-amber-50 p-3 text-sm text-amber-800">
              {state.unreadable} item(s) couldn&apos;t be decrypted and were hidden. They may be damaged or tampered with.
            </p>
          )}
          <VaultView items={state.items} lockInSeconds={lockIn} onLock={lock} onCreate={create} onUpdate={update} onDelete={remove} />
        </>
      )}
    </div>
  );
}
