"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { EmergencyJoinCard } from "@/components/vault/EmergencyJoinCard";
import { EmergencyPanel } from "@/components/vault/EmergencyPanel";
import { FamilyPanel } from "@/components/vault/FamilyPanel";
import { HealthPanel } from "@/components/vault/HealthPanel";
import { TrustedPanel } from "@/components/vault/TrustedPanel";
import { JoinCard } from "@/components/vault/JoinCard";
import { VaultSetup } from "@/components/vault/Setup";
import { VaultUnlock } from "@/components/vault/Unlock";
import { displayItem, familyReaders, personalReaders } from "@/lib/vault/home";
import { HomeNet, type Target } from "@/components/vault/HomeNet";
import { VaultView } from "@/components/vault/VaultView";
import { api, ApiError, type Me } from "@/lib/api";
import { DecryptionError } from "@/lib/crypto/core";
import { parseEmergencyFragment } from "@/lib/crypto/emergency";
import { decryptVaultName, KeyChangedError, RecoveryRequired, parseInviteFragment } from "@/lib/crypto/family";
import {
  makePrfMethod, openItem, openVaultKey, sealItemUpdate, sealNewItem, unlockWithPrf, unlockWithRecoveryKey,
  type KeysResponse, type UnlockedIdentity,
} from "@/lib/crypto/keyring";
import { FileTooLargeError, MAX_FILE_BYTES, openFileContent, openFileMeta, sealFile } from "@/lib/crypto/files";
import { RecoveryKeyFormatError } from "@/lib/crypto/recovery";
import { friendlyPasskeyError, getPrfAssertion } from "@/lib/passkey";
import { emergencyApi, vaultApi, type TrustedGrant, type Usage, type VaultInfo } from "@/lib/vault/api";
import { confirmAcceptedContacts, openReleased } from "@/lib/vault/emergency";
import { checkEpoch, EpochRollbackError, recordEpoch } from "@/lib/vault/epochs";
import { captureJoinFromUrl, confirmAcceptedInvites, createFamily, pendingJoin, rekey, type PendingLink } from "@/lib/vault/family";
import { takePendingPrf } from "@/lib/vault/handoff";
import { ITEM_TYPES, type ItemValue, type OpenFile, type OpenItem } from "@/lib/vault/items";

const AUTO_LOCK_SECONDS = 15 * 60;

type Method = KeysResponse["unlock_methods"][number];
type Notice = { tone: "ok" | "warn"; text: string } | null;

interface OpenVault {
  info: VaultInfo;
  key: CryptoKey;
  name: string;
}

type State =
  | { kind: "loading" }
  | { kind: "failed" }
  | { kind: "setup"; turn: number; me: Me }
  | { kind: "locked"; me: Me; methods: Method[] }
  | {
      kind: "unlocked"; turn: number; me: Me; identity: UnlockedIdentity; methods: Method[];
      vaults: OpenVault[]; vaultId: string; vaultKey: CryptoKey; epoch: number;
      items: OpenItem[]; files: OpenFile[]; usage: Usage | null; unreadable: number;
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
  const [join, setJoin] = useState<PendingLink | null>(null);
  const [emergencyView, setEmergencyView] = useState<{ grantId: string; owner: string; vaultId: string; items: OpenItem[]; files: OpenFile[]; unreadable: number } | null>(null);
  const lastActivity = useRef(0);
  const [homeOpen, setHomeOpen] = useState(false);
  // Goes up on every lock. Work started in an earlier turn must never open or show anything.
  const turn = useRef(0);
  // The turn in which the signed-in session last changed. Anything older belongs to the previous session.
  const sessionTurn = useRef(0);
  const [formKey, setFormKey] = useState(0); // new key = new forms, even if React never paints the loading screen

  // ---------------------------------------------------------------- open vaults once we have an identity
  const openAll = useCallback(async (me: Me, identity: UnlockedIdentity) => {
    const vaults: OpenVault[] = [];
    const problems: string[] = [];
    for (const info of await vaultApi.vaults()) {
      try {
        checkEpoch(me.id, info.id, info.key_epoch);
        const key = await openVaultKey(identity, info.id, info.wrapped_vk, info.key_epoch);
        recordEpoch(me.id, info.id, info.key_epoch);
        const name = info.kind === "personal" ? "Personal" : info.enc_name ? await decryptVaultName(key, info.id, info.enc_name) : "Family vault";
        vaults.push({ info, key, name });
      } catch (e) {
        problems.push(e instanceof EpochRollbackError ? e.message : "One shared vault couldn't be opened. Its key may have been changed or tampered with.");
      }
    }
    return { vaults, problems };
  }, []);

  /** Owner housekeeping: add verified invitees, re-key vaults someone left. */
  const ownerTasks = useCallback(async (identity: UnlockedIdentity, vaults: OpenVault[]) => {
    const news: string[] = [];
    let changed = false;
    const personal = vaults.find((v) => v.info.kind === "personal");
    if (personal) {
      try {
        const { added, blocked } = await confirmAcceptedContacts(identity, personal.info);
        if (added.length) news.push(`${added.join(", ")} is now your emergency contact.`);
        if (blocked.length) news.push(`⚠️ An emergency-contact invite (accepted as ${blocked.join(", ")}) failed its security check and was cancelled.`);
        for (const a of await emergencyApi.alerts()) {
          news.push(a.released
            ? `⚠️ ${a.contact} has emergency access to your vault. If that's not OK, press Deny under Emergency access.`
            : `⚠️ ${a.contact} asked for emergency access. They get in on ${new Date(a.release_at).toLocaleString()} unless you press Deny under Emergency access.`);
        }
      } catch {
        news.push("Couldn't check your emergency contacts. It will retry next time.");
      }
    }
    for (const v of vaults) {
      if (v.info.kind !== "family" || v.info.role !== "owner") continue;
      try {
        if (v.info.needs_rotation) {
          if (v.info.unfinished_uploads?.length) {
            news.push(`Rotation cancels unfinished uploads in "${v.name}". Upload again after it completes: ${v.info.unfinished_uploads.join(", ")}.`);
          }
          await rekey(identity, v.info, v.key);
          news.push(`"${v.name}" is secured with a new key.`);
          changed = true;
          continue; // invites were reset by the re-key
        }
        const { added, blocked } = await confirmAcceptedInvites(identity, v.info);
        if (added.length) { news.push(`${added.join(", ")} joined "${v.name}".`); changed = true; }
        if (blocked.length) news.push(`⚠️ An invite to "${v.name}" (accepted as ${blocked.join(", ")}) failed its security check and was cancelled. Nothing was shared.`);
      } catch (e) {
        if (e instanceof RecoveryRequired) {
          news.push(`⚠️ "${v.name}" is frozen. Review recovery in this vault. Items: ${e.items.map(i => i.id + " v" + i.version).join(", ") || "none"}. Files: ${e.files.map(f => f.id).join(", ") || "none"}.`);
          continue;
        }
        news.push(e instanceof KeyChangedError ? `⚠️ ${e.message}` : `Couldn't finish updating "${v.name}". It will retry next time.`);
      }
    }
    return { news, changed };
  }, []);

  const loadContents = useCallback(async (v: OpenVault) => {
    const id = v.info.id;
    const items: OpenItem[] = [];
    let unreadable = 0;
    for (const it of await vaultApi.items(id)) {
      try {
        const { value: raw, itemKey } = await openItem<unknown>(v.key, id, it);
        const value = displayItem(raw);
        if (!isItemValue(value)) throw new DecryptionError();
        items.push({ id: it.id, version: it.version, updatedAt: it.updated_at, itemKey, value });
      } catch {
        unreadable++; // tampered or corrupted: never shown, never trusted
      }
    }
    const files: OpenFile[] = [];
    for (const f of await vaultApi.files(id)) {
      try {
        const { fileKey, meta } = await openFileMeta(v.key, id, f);
        files.push({ id: f.id, itemId: f.item_id, fileKey, meta, chunkCount: f.chunk_count, createdAt: f.created_at });
      } catch {
        unreadable++;
      }
    }
    const usage = await vaultApi.usage(id).catch(() => null);
    return { vaultId: id, vaultKey: v.key, epoch: v.info.key_epoch, items, files, usage, unreadable };
  }, []);

  const openWith = useCallback(async (started: number, me: Me, identity: UnlockedIdentity, methods: Method[], prefer?: string, extra: string[] = []) => {
    /** Locked while this was running: stay locked, whatever screen it started from. */
    const cancelled = () => {
      if (started === turn.current) return false;
      // After an auth change even the locked screen must not come from the old account.
      if (started >= sessionTurn.current) setState((s) => (s.kind === "unlocked" ? s : { kind: "locked", me, methods }));
      return true;
    };
    if (cancelled()) return false;
    let { vaults, problems } = await openAll(me, identity);
    if (cancelled()) return false;
    const { news, changed } = await ownerTasks(identity, vaults);
    if (changed) ({ vaults, problems } = await openAll(me, identity));
    const current = vaults.find((v) => v.info.id === prefer) ?? vaults.find((v) => v.info.kind === "personal");
    if (!current) throw new Error("Vault not found.");
    const contents = await loadContents(current);
    if (cancelled()) return false;
    const messages = [...extra, ...news, ...problems];
    setNotice(messages.length ? { tone: messages.some((m) => m.startsWith("⚠️") || problems.includes(m)) ? "warn" : "ok", text: messages.join(" ") } : null);
    setLockIn(AUTO_LOCK_SECONDS);
    setJoin(pendingJoin());
    setState({ kind: "unlocked", turn: started, me, identity, methods, vaults, ...contents });
    return true;
  }, [openAll, ownerTasks, loadContents]);

  // ---------------------------------------------------------------- load (+ zero-tap unlock right after sign-in)
  const loadSession = useCallback(async () => {
    const started = turn.current;
    const stale = () => started < sessionTurn.current;
    try {
      const me = await api<Me>("/api/auth/me");
      const keys = await vaultApi.keys();
      if (stale()) return;
      if (!keys.set_up) return setState({ kind: "setup", turn: started, me });
      const pending = takePendingPrf(me.id);
      if (pending && keys.unlock_methods.some((m) => m.type === "prf" && m.credential_id === pending.credentialId)) {
        try {
          await openWith(started, me, await unlockWithPrf(me.id, keys, pending.credentialId, pending.output), keys.unlock_methods);
          return;
        } catch {
          /* fall through to the locked screen */
        } finally {
          pending.output.fill(0);
        }
      }
      pending?.output.fill(0);
      if (!stale()) setState({ kind: "locked", me, methods: keys.unlock_methods });
    } catch (e) {
      if (stale()) return;
      if (e instanceof ApiError && e.status === 401) router.replace(pendingJoin() ? "/login?next=/vault" : "/login");
      else setState((s) => (s.kind === "loading" ? { kind: "failed" } : s));
    }
  }, [router, openWith]);

  useEffect(() => {
    (async () => {
      setHomeOpen(location.hash === "#home-net");
      captureJoinFromUrl(parseInviteFragment, parseEmergencyFragment); // invite links: move the #secret out of the URL first
      await loadSession();
    })();
  }, [loadSession]);

  // ---------------------------------------------------------------- lock + idle timer
  const lock = useCallback(() => {
    turn.current++;
    setHomeOpen(false);
    // Dropping every reference lets the CryptoKeys be garbage-collected.
    setState((s) => (s.kind === "unlocked" ? { kind: "locked", me: s.me, methods: s.methods } : s));
    setEmergencyView(null);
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
  async function enrolPasskey(started: number, me: Me, userKey: CryptoKey): Promise<Method[] | null> {
    try {
      const a = await getPrfAssertion();
      if (started !== turn.current) return null; // locked or signed out while the passkey prompt was open
      if (!a.prf) {
        setNotice({ tone: "warn", text: NO_PRF });
        return null;
      }
      await vaultApi.addPrfMethod(await makePrfMethod(me.id, userKey, a.credentialId, a.prf));
      if (started !== turn.current) return null;
      setNotice({ tone: "ok", text: "Fingerprint / face unlock is on. Next time, unlock with one touch." });
      return (await vaultApi.keys()).unlock_methods;
    } catch (e) {
      if (started !== turn.current) return null;
      setNotice({ tone: "warn", text: `Fingerprint unlock wasn't set up: ${friendlyPasskeyError(e)} You can try again next time you use your recovery key.` });
      return null;
    }
  }

  async function unlockRecovery(me: Me, recoveryKey: string, enrol: boolean) {
    const started = turn.current;
    const keys = await vaultApi.keys();
    let r;
    try {
      r = await unlockWithRecoveryKey(me.id, keys, recoveryKey, { exportableUserKey: enrol });
    } catch (e) {
      if (e instanceof RecoveryKeyFormatError) throw e;
      if (e instanceof DecryptionError) throw new Error("That recovery key doesn't match this vault.");
      throw e;
    }
    if (!await openWith(started, me, r, keys.unlock_methods)) return;
    if (enrol && r.userKey) {
      const methods = await enrolPasskey(started, me, r.userKey);
      if (methods && started === turn.current) setState((s) => (s.kind === "unlocked" ? { ...s, methods } : s));
    }
  }

  async function unlockPasskey(me: Me) {
    const started = turn.current;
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
      await openWith(started, me, await unlockWithPrf(me.id, keys, a.credentialId, a.prf), keys.unlock_methods);
    } catch (e) {
      if (e instanceof DecryptionError) throw new Error("This passkey couldn't unlock the Vault. Use your recovery key and set up fingerprint unlock again.");
      throw e;
    }
  }

  async function removeMethod(id: string) {
    if (!window.confirm("Turn off fingerprint / face unlock for this passkey? You can turn it on again with your recovery key.")) return;
    const started = turn.current;
    try {
      await vaultApi.removeUnlockMethod(id);
      const methods = (await vaultApi.keys()).unlock_methods;
      if (started === turn.current) setState((s) => (s.kind === "unlocked" ? { ...s, methods } : s));
    } catch {
      if (started === turn.current) setNotice({ tone: "warn", text: "Couldn't confirm that passkey unlock was turned off. Reload the page and check." });
    }
  }

  // ---------------------------------------------------------------- vaults
  useEffect(() => {
    function protectInventory() {
      if (homeOpen || emergencyView?.items.some(i => i.value.type === "homenet") ||
          (state.kind === "unlocked" && state.items.some(i => i.value.type === "homenet"))) lock();
    }
    window.addEventListener("pagehide", protectInventory);
    return () => {
      window.removeEventListener("pagehide", protectInventory);
    };
  }, [homeOpen, state, emergencyView, lock]);

  // Signed out (here or in another tab) or a different user: lock, and also drop the old account and any
  // setup kit or half-typed recovery key. Nothing account-specific shows until the server says who is signed in.
  useEffect(() => {
    function sessionChanged() {
      lock();
      sessionTurn.current = turn.current;
      setJoin(null);
      setFormKey((k) => k + 1);
      setState({ kind: "loading" }); // unmounts the setup and unlock forms
      void loadSession();
    }
    window.addEventListener("aegis:auth-changed", sessionChanged);
    return () => window.removeEventListener("aegis:auth-changed", sessionChanged);
  }, [lock, loadSession]);

  async function switchTo(id: string) {
    if (state.kind !== "unlocked" || id === state.vaultId) return;
    const v = state.vaults.find((x) => x.info.id === id);
    if (!v) return;
    let contents: Awaited<ReturnType<typeof loadContents>>;
    try {
      contents = await loadContents(v);
    } catch {
      if (state.turn === turn.current) setNotice({ tone: "warn", text: `Couldn't open "${v.name}". Check your connection and try again.` });
      return;
    }
    if (state.turn !== turn.current) return;
    setState((s) => (s.kind === "unlocked" ? { ...s, ...contents } : s));
  }

  async function refresh(prefer?: string, message?: string) {
    if (state.kind !== "unlocked" || state.turn !== turn.current) return;
    await openWith(state.turn, state.me, state.identity, state.methods, prefer, message ? [message] : []);
  }

  async function newFamily(name: string) {
    if (state.kind !== "unlocked") return;
    const id = await createFamily(state.identity, name);
    await refresh(id, `"${name}" is ready. Invite your family from the panel below.`);
  }

  async function openEmergency(g: TrustedGrant) {
    if (state.kind !== "unlocked") return;
    const r = await openReleased(state.identity, g);
    if (state.turn !== turn.current) return;
    setEmergencyView({ grantId: g.id, owner: g.owner, ...r });
    window.scrollTo(0, 0);
  }

  // ---------------------------------------------------------------- items
  /** Show a finished change, but only in the vault it was made in: another may have been opened meanwhile. */
  function show(vaultId: string, change: (s: Extract<State, { kind: "unlocked" }>) => Partial<Extract<State, { kind: "unlocked" }>>) {
    setState((s) => (s.kind === "unlocked" && s.vaultId === vaultId ? { ...s, ...change(s) } : s));
  }
  /** Added once, even if the vault was reloaded with it in the meantime. */
  const withNew = <T extends { id: string }>(list: T[], x: T) => [...list.filter((y) => y.id !== x.id), x];

  async function create(v: ItemValue) {
    if (state.kind !== "unlocked") return;
    const sealed = await sealNewItem(state.vaultKey, state.vaultId, v);
    const saved = await vaultApi.create(state.vaultId, sealed, state.epoch);
    const { itemKey } = await openItem<ItemValue>(state.vaultKey, state.vaultId, saved);
    const item: OpenItem = { id: saved.id, version: saved.version, updatedAt: saved.updated_at, itemKey, value: v };
    show(state.vaultId, (s) => ({ items: withNew(s.items, item) }));
  }

  async function update(item: OpenItem, v: ItemValue) {
    if (state.kind !== "unlocked") return;
    const next = await sealItemUpdate(item.itemKey, state.vaultId, item.id, item.version, v);
    const saved = await vaultApi.update(state.vaultId, item.id, next.version, next.data);
    show(state.vaultId, (s) => ({ items: s.items.map((i) => (i.id === item.id ? { ...i, version: saved.version, updatedAt: saved.updated_at, value: v } : i)) }));
  }

  async function remove(item: OpenItem) {
    if (state.kind !== "unlocked") return;
    await vaultApi.remove(state.vaultId, item.id);
    const usage = await vaultApi.usage(state.vaultId).catch(() => null);
    show(state.vaultId, (s) => ({ usage, items: s.items.filter((i) => i.id !== item.id), files: s.files.filter((f) => f.itemId !== item.id) }));
  }

  // ---------------------------------------------------------------- files
  async function attach(item: OpenItem, file: File, onProgress: (done: number, total: number) => void) {
    if (state.kind !== "unlocked") return;
    if (file.size > MAX_FILE_BYTES) throw new FileTooLargeError();
    const { vaultId, vaultKey, epoch } = state;
    const content = new Uint8Array(await file.arrayBuffer());
    const sealed = await sealFile(vaultKey, vaultId, item.id, content, { name: file.name, type: file.type, size: file.size });
    content.fill(0);
    let saved;
    try {
      saved = await vaultApi.uploadFile(vaultId, item.id, sealed, epoch, onProgress);
    } catch (e) {
      vaultApi.removeFile(vaultId, sealed.id).catch(() => {}); // free the half-uploaded reservation
      throw e;
    }
    const { fileKey, meta } = await openFileMeta(vaultKey, vaultId, saved);
    const usage = await vaultApi.usage(vaultId).catch(() => null);
    const open: OpenFile = { id: saved.id, itemId: item.id, fileKey, meta, chunkCount: saved.chunk_count, createdAt: saved.created_at };
    show(vaultId, (s) => ({ usage, files: withNew(s.files, open) }));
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
    show(state.vaultId, (s) => ({ usage, files: s.files.filter((x) => x.id !== f.id) }));
  }

  // ---------------------------------------------------------------- render
  const prfMethods = state.kind === "unlocked" || state.kind === "locked" ? state.methods.filter((m) => m.type === "prf") : [];
  const currentVault = state.kind === "unlocked" ? state.vaults.find((v) => v.info.id === state.vaultId) : undefined;
  const targets: Target[] = state.kind !== "unlocked" ? [] : state.vaults.filter(v => !v.info.needs_rotation).map(({ info, name, key }) => ({
    id: info.id, name, family: info.kind === "family",
    readers: async () => info.kind === "family"
      ? familyReaders(await vaultApi.members(info.id))
      : personalReaders(await emergencyApi.mine(), info.id),
    save: async value => {
      const sealed = await sealNewItem(key, info.id, value);
      const saved = await vaultApi.create(info.id, sealed, info.key_epoch);
      const { itemKey } = await openItem(key, info.id, saved);
      const item = { id: saved.id, version: saved.version, updatedAt: saved.updated_at, itemKey, value };
      show(info.id, s => ({ items: withNew(s.items, item) }));
    },
  }));
  return (
    <div className="mx-auto max-w-5xl px-4 py-10">
      {notice && (
        <p role="status" className={`mb-4 rounded-xl p-3 text-sm ${notice.tone === "ok" ? "bg-emerald-50 text-emerald-800" : "bg-amber-50 text-amber-800"}`}>
          {notice.text}
        </p>
      )}
      {state.kind !== "loading" && state.kind !== "failed" && !emergencyView && <section id="home-net" className="mb-5 rounded-xl border border-slate-200 bg-white p-5">
        <button className="font-semibold text-brand-800" aria-expanded={homeOpen}
          onClick={() => setHomeOpen(!homeOpen)}>{homeOpen ? "Close Home Net and discard draft" : "Home Net · New inventory"}</button>
        {homeOpen && <HomeNet targets={targets} />}
      </section>}
      {state.kind === "loading" && <p className="text-center text-slate-500">Loading…</p>}
      {state.kind === "failed" && (
        <div role="alert" className="mx-auto max-w-xl rounded-xl bg-amber-50 p-5 text-amber-900">
          <p className="font-semibold">Couldn&apos;t reach your Vault</p>
          <p className="mt-1 text-sm">Nothing is lost. Check your connection and try again.</p>
          <button onClick={() => { setState({ kind: "loading" }); void loadSession(); }}
            className="mt-3 min-h-11 rounded-lg bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Try again</button>
        </div>
      )}
      {state.kind === "setup" && (
        <VaultSetup key={formKey} userId={state.me.id} username={state.me.username} save={vaultApi.setup}
          onDone={async (rk) => {
            if (state.turn < sessionTurn.current) return; // saved after sign-out: never open it in the next session
            await unlockRecovery(state.me, rk, true);
          }} />
      )}
      {state.kind === "locked" && (
        <VaultUnlock key={formKey} hasPasskeyUnlock={prfMethods.length > 0}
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
          {join?.kind === "family" && <JoinCard invite={join} identity={state.identity} onDone={() => setJoin(null)} />}
          {join?.kind === "emergency" && <EmergencyJoinCard link={join} identity={state.identity} onDone={() => setJoin(null)} />}
          {emergencyView ? (
            <>
              <p role="alert" className="mb-4 rounded-xl bg-amber-50 p-3 text-sm text-amber-900">
                🆘 Emergency access to <b>{emergencyView.owner}</b>&apos;s vault. Read-only. {emergencyView.owner} can see that you opened it.
                {emergencyView.unreadable > 0 && ` ${emergencyView.unreadable} item(s) couldn't be decrypted.`}
              </p>
              <VaultView title={`${emergencyView.owner}'s vault`} readOnly lockLabel="← Back to my vault" items={emergencyView.items}
                lockInSeconds={lockIn} onLock={() => setEmergencyView(null)}
                onCreate={async () => {}} onUpdate={async () => {}} onDelete={async () => {}}
                files={emergencyView.files} usage={null} onAttach={async () => {}} onDeleteFile={async () => {}}
                onOpenFile={(f) => openFileContent(f.fileKey, emergencyView.vaultId, f.id, f.chunkCount, f.meta, (i) => emergencyApi.chunk(emergencyView.grantId, f.id, i))} />
            </>
          ) : (<>
          <VaultSwitcher vaults={state.vaults} current={state.vaultId} onSelect={switchTo} onCreate={newFamily} />
          {currentVault?.info.needs_rotation && <p role="alert" className="my-4 rounded-lg bg-amber-50 p-4">
            Changes are locked. The owner must open Aegis to finish securing this vault. Other members can still read it.
          </p>}
          <VaultView readOnly={currentVault?.info.needs_rotation} key={state.vaultId + String(currentVault?.info.needs_rotation)} homeTarget={targets.find(t => t.id === state.vaultId)} title={currentVault?.name ?? "Vault"} items={state.items} lockInSeconds={lockIn} onLock={lock} onCreate={create} onUpdate={update} onDelete={remove}
            files={state.files} usage={state.usage} onAttach={attach} onOpenFile={openFile} onDeleteFile={removeFile} />
          {currentVault?.info.kind === "family" && (
            <FamilyPanel key={`${currentVault.info.id}:${currentVault.info.key_epoch}:${currentVault.info.needs_rotation}`} vault={currentVault.info} name={currentVault.name}
              vaultKey={currentVault.key} identity={state.identity}
              onUncertain={() => {
                lock();
                setNotice({ tone: "warn", text: "The membership change could not be verified. Unlock again to reload the vault and check access." });
              }}
              onChanged={(msg) => refresh(currentVault.info.id, msg)}
              onGone={(msg) => refresh(undefined, msg)} />
          )}
          <HealthPanel key={state.vaultId} items={state.items} report={currentVault?.info.kind === "personal"} />
          {currentVault?.info.kind === "personal" && <EmergencyPanel vaultKey={currentVault.key} />}
          {currentVault?.info.kind === "personal" && <TrustedPanel onOpen={openEmergency} />}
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
          </>)}
        </>
      )}
    </div>
  );
}

function VaultSwitcher({ vaults, current, onSelect, onCreate }: {
  vaults: OpenVault[];
  current: string;
  onSelect: (id: string) => Promise<void>;
  onCreate: (name: string) => Promise<void>;
}) {
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await onCreate(name.trim());
      setAdding(false);
      setName("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't create the vault.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mb-6">
      <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Vaults">
        {vaults.map((v) => (
          <button key={v.info.id} role="tab" aria-selected={v.info.id === current} onClick={() => onSelect(v.info.id)}
            className={`rounded-full border px-4 py-1.5 text-sm ${v.info.id === current ? "border-brand-600 bg-brand-600 text-white" : "border-slate-300 bg-white hover:bg-slate-100"}`}>
            {v.info.kind === "personal" ? "🔒" : "👨‍👩‍👧"} {v.name}
            {v.info.kind === "family" && <span className="ml-1 opacity-75">· {v.info.member_count}</span>}
          </button>
        ))}
        {!adding && (
          <button onClick={() => setAdding(true)} className="rounded-full border border-dashed border-slate-400 px-4 py-1.5 text-sm text-slate-600 hover:bg-slate-100">
            + New family vault
          </button>
        )}
      </div>
      {adding && (
        <form onSubmit={submit} className="mt-3 flex flex-wrap items-center gap-2">
          <input autoFocus value={name} maxLength={80} onChange={(e) => setName(e.target.value)} placeholder="e.g. Sharma family"
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm outline-none focus:border-brand-500" />
          <button disabled={busy || !name.trim()} className="rounded-lg bg-brand-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-brand-500 disabled:opacity-50">
            {busy ? "Creating…" : "Create"}
          </button>
          <button type="button" onClick={() => setAdding(false)} className="text-sm text-slate-500 hover:underline">Cancel</button>
          <span className="w-full text-xs text-slate-500">The name is encrypted too. Only people you invite can see it.</span>
          {error && <span role="alert" className="text-sm text-red-700">{error}</span>}
        </form>
      )}
    </div>
  );
}
