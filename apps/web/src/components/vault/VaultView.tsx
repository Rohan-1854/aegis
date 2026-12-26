"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import type { Usage } from "@/lib/vault/api";
import { copySecret } from "@/lib/vault/clipboard";
import { ITEM_TYPES, type ItemType, type ItemValue, type OpenFile, type OpenItem } from "@/lib/vault/items";
import { Attachments } from "./Attachments";
import { HomeNet, type Target } from "./HomeNet";
import { ItemEditor } from "./ItemEditor";

interface Props {
  homeTarget?: Target;
  title?: string;
  readOnly?: boolean; // emergency access: view and copy only
  lockLabel?: string;
  items: OpenItem[];
  lockInSeconds: number;
  onLock: () => void;
  onCreate: (v: ItemValue) => Promise<void>;
  onUpdate: (item: OpenItem, v: ItemValue) => Promise<void>;
  onDelete: (item: OpenItem) => Promise<void>;
  files: OpenFile[];
  usage: Usage | null;
  onAttach: (item: OpenItem, file: File, onProgress: (done: number, total: number) => void) => Promise<void>;
  onOpenFile: (file: OpenFile) => Promise<Uint8Array<ArrayBuffer>>;
  onDeleteFile: (file: OpenFile) => Promise<void>;
}

type Mode = { kind: "view"; id: string } | { kind: "edit"; id: string } | { kind: "new"; type: ItemType } | { kind: "none" };

function safeHref(url: string): string | null {
  try {
    const u = new URL(url.includes("://") ? url : `https://${url}`);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null; // never javascript: etc.
  } catch {
    return null;
  }
}

export function VaultView({ homeTarget, title = "Vault", readOnly = false, lockLabel = "Lock now", items, lockInSeconds, onLock, onCreate, onUpdate, onDelete, files, usage, onAttach, onOpenFile, onDeleteFile }: Props) {
  const [q, setQ] = useState("");
  const [mode, setMode] = useState<Mode>({ kind: "none" });
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const panel = useRef<HTMLElement>(null);

  function say(text: string, ms = 3000) {
    clearTimeout(toastTimer.current);
    setToast(text);
    toastTimer.current = setTimeout(() => setToast(null), ms);
  }
  useEffect(() => () => clearTimeout(toastTimer.current), []);
  // On a phone the form and the details sit below the list, so bring them into view.
  useEffect(() => { if (mode.kind !== "none") panel.current?.scrollIntoView?.({ block: "nearest" }); }, [mode]);

  const filtered = useMemo(() => {
    const s = q.trim().toLowerCase();
    const list = [...items].sort((a, b) => a.value.title.localeCompare(b.value.title));
    if (!s) return list;
    return list.filter((i) => i.value.title.toLowerCase().includes(s) || (i.value.fields.url ?? "").toLowerCase().includes(s)
      || (i.value.fields.username ?? "").toLowerCase().includes(s));
  }, [items, q]);

  const selected = mode.kind === "view" || mode.kind === "edit" ? items.find((i) => i.id === mode.id) : undefined;

  async function copy(label: string, value: string) {
    try {
      await copySecret(value);
      say(`${label} copied. Clipboard clears in 30 s.`);
    } catch {
      say("Couldn't access the clipboard.");
    }
  }

  const mins = Math.floor(lockInSeconds / 60);
  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">{title}</h1>
          <p className="text-sm text-slate-500">🔓 Unlocked · auto-locks in {mins > 0 ? `${mins} min` : `${lockInSeconds} s`} of inactivity</p>
        </div>
        <button onClick={onLock} className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700">{lockLabel}</button>
      </div>

      <div className="mt-6 grid gap-6 md:grid-cols-[280px_1fr]">
        <aside>
          <input value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search this vault" placeholder="Search…"
            className="w-full rounded-lg border border-slate-300 px-3 py-2 outline-none focus:border-brand-500" />
          {!readOnly && (
            <div className="mt-3 flex flex-wrap gap-2">
              <button onClick={() => setMode({ kind: "new", type: "login" })}
                className="min-h-11 w-full rounded-xl bg-brand-600 px-4 py-2 font-semibold text-white hover:bg-brand-500">Add a login</button>
              {(Object.keys(ITEM_TYPES) as ItemType[]).filter(t => t !== "homenet" && t !== "login").map((t) => (
                <button key={t} onClick={() => setMode({ kind: "new", type: t })}
                  className="min-h-11 rounded-full border border-slate-300 bg-white px-4 py-2 text-sm hover:bg-slate-100">+ {ITEM_TYPES[t].label}</button>
              ))}
            </div>
          )}
          <ul className="mt-4 divide-y divide-slate-100 rounded-xl border border-slate-200 bg-white">
            {filtered.length === 0 && <li className="p-4 text-sm text-slate-500">{items.length ? "No matches." : readOnly ? "This vault is empty." : "Your vault is empty. Add your first item above."}</li>}
            {filtered.map((i) => (
              <li key={i.id}>
                <button onClick={() => setMode({ kind: "view", id: i.id })}
                  className={`flex w-full items-center gap-3 p-3 text-left hover:bg-slate-50 ${selected?.id === i.id ? "bg-brand-50" : ""}`}>
                  <span aria-hidden>{ITEM_TYPES[i.value.type].icon}</span>
                  <span className="min-w-0">
                    <span className="block truncate font-medium">{i.value.title}</span>
                    <span className="block truncate text-xs text-slate-500">{i.value.fields.username || ITEM_TYPES[i.value.type].label}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </aside>

        <section ref={panel} className="rounded-2xl border border-slate-200 bg-white p-6">
          {mode.kind === "none" && <p className="text-slate-500">Select an item or add a new one.</p>}

          {mode.kind === "new" && (
            <>
              <h2 className="mb-4 text-lg font-semibold">New {ITEM_TYPES[mode.type].label.toLowerCase()}</h2>
              <ItemEditor
                initial={{ type: mode.type, title: "", fields: {} }}
                onCancel={() => setMode({ kind: "none" })}
                onSave={async (v) => { await onCreate(v); setMode({ kind: "none" }); say(`Saved in ${title}. It is in the list now.`, 5000); }}
              />
            </>
          )}

          {mode.kind === "edit" && selected && selected.value.type !== "homenet" && (
            <>
              <h2 className="mb-4 text-lg font-semibold">Edit {selected.value.title}</h2>
              <ItemEditor initial={selected.value} onCancel={() => setMode({ kind: "view", id: selected.id })}
                onSave={async (v) => { await onUpdate(selected, v); setMode({ kind: "view", id: selected.id }); say("Changes saved."); }} />
            </>
          )}

          {mode.kind === "view" && selected && (
            <>
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="text-xs uppercase tracking-wide text-slate-500">{ITEM_TYPES[selected.value.type].label}</p>
                  <h2 className="text-xl font-semibold">{selected.value.title}</h2>
                </div>
                <div className={`flex gap-2 ${readOnly ? "hidden" : ""}`}>
                  {selected.value.type !== "homenet" && <button onClick={() => setMode({ kind: "edit", id: selected.id })} className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-100">Edit</button>}
                  <button onClick={async () => {
                    const n = files.filter((f) => f.itemId === selected.id).length;
                    if (!window.confirm(`Delete "${selected.value.title}"${n ? ` and its ${n} file(s)` : ""}? This can't be undone.`)) return;
                    try {
                      await onDelete(selected);
                      setMode({ kind: "none" });
                    } catch {
                      say("Couldn't delete it. It is still in your vault. Check your connection and try again.", 6000);
                    }
                  }} className="rounded-lg border border-red-200 px-3 py-1.5 text-sm text-red-700 hover:bg-red-50">Delete</button>
                </div>
              </div>
              {selected.value.type === "homenet" && <HomeNet key={selected.id} item={selected.value} readOnly={readOnly || !homeTarget}
                targets={homeTarget ? [{ ...homeTarget, save: v => onUpdate(selected, v) }] : []} />}
              <dl className="mt-5 space-y-4">
                {ITEM_TYPES[selected.value.type].fields.map((f) => {
                  const v = selected.value.fields[f.key];
                  if (!v) return null;
                  const key = `${selected.id}:${f.key}`;
                  const hidden = f.secret && !revealed[key];
                  const href = f.key === "url" ? safeHref(v) : null;
                  return (
                    <div key={f.key}>
                      <dt className="text-xs font-medium text-slate-500">{f.label}</dt>
                      <dd className="mt-1 flex items-start gap-2">
                        <span className={`min-w-0 flex-1 break-words ${f.multiline ? "whitespace-pre-wrap" : "font-mono"}`}>
                          {hidden ? "••••••••••••" : href ? <a href={href} target="_blank" rel="noopener noreferrer" className="text-brand-600 hover:underline">{v}</a> : v}
                        </span>
                        {f.secret && (
                          <button onClick={() => setRevealed((r) => ({ ...r, [key]: !r[key] }))} className="rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-100">
                            {hidden ? "Show" : "Hide"}
                          </button>
                        )}
                        <button onClick={() => copy(f.label, v)} className="rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-100">Copy</button>
                      </dd>
                    </div>
                  );
                })}
              </dl>
              {selected.value.type !== "homenet" && <Attachments key={selected.id} readOnly={readOnly} files={files.filter((f) => f.itemId === selected.id)} usage={usage}
                onAttach={(file, progress) => onAttach(selected, file, progress)} onOpen={onOpenFile} onDelete={onDeleteFile} />}
              <p className="mt-6 text-xs text-slate-500">Last changed {new Date(selected.updatedAt).toLocaleString()} · version {selected.version}</p>
            </>
          )}
        </section>
      </div>

      {toast && <div role="status" className="fixed bottom-6 left-1/2 -translate-x-1/2 rounded-full bg-slate-900 px-4 py-2 text-sm text-white shadow-lg">{toast}</div>}
    </div>
  );
}
