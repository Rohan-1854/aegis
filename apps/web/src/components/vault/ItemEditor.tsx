"use client";

import { useState } from "react";
import { generatePassword } from "@/lib/vault/generator";
import { strength } from "@/lib/vault/strength";
import { ITEM_TYPES, type ItemType, type ItemValue } from "@/lib/vault/items";

interface Props {
  initial: ItemValue;
  onSave: (v: ItemValue) => Promise<void>;
  onCancel: () => void;
}

export function ItemEditor({ initial, onSave, onCancel }: Props) {
  const [value, setValue] = useState<ItemValue>(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [show, setShow] = useState<Record<string, boolean>>({});
  const def = ITEM_TYPES[value.type as ItemType];

  const setField = (k: string, v: string) => setValue((s) => ({ ...s, fields: { ...s.fields, [k]: v } }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!value.title.trim()) return setError("Give it a name.");
    setBusy(true);
    setError(null);
    try {
      await onSave({ ...value, title: value.title.trim() });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't save.");
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <label className="text-sm font-medium" htmlFor="title">Name</label>
        <input id="title" autoFocus value={value.title} maxLength={120} onChange={(e) => setValue({ ...value, title: e.target.value })}
          placeholder={def.label === "Login" ? "e.g. SBI net banking" : `e.g. ${def.label}`}
          className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 outline-none focus:border-brand-500" />
      </div>

      {def.fields.map((f) => {
        const v = value.fields[f.key] ?? "";
        const masked = f.secret && !show[f.key] && !f.multiline;
        return (
          <div key={f.key}>
            <label className="text-sm font-medium" htmlFor={f.key}>{f.label}</label>
            {f.multiline ? (
              <textarea id={f.key} value={v} rows={3} maxLength={10_000} onChange={(e) => setField(f.key, e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 outline-none focus:border-brand-500" />
            ) : (
              <div className="mt-1 flex gap-2">
                <input id={f.key} type={masked ? "password" : "text"} value={v} maxLength={2000} placeholder={f.placeholder}
                  autoComplete={f.secret ? "new-password" : "off"} spellCheck={false}
                  onChange={(e) => setField(f.key, e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono outline-none focus:border-brand-500" />
                {f.secret && (
                  <button type="button" onClick={() => setShow((s) => ({ ...s, [f.key]: !s[f.key] }))}
                    className="rounded-lg border border-slate-300 px-3 text-sm hover:bg-slate-100">{show[f.key] ? "Hide" : "Show"}</button>
                )}
                {f.password && (
                  <button type="button" onClick={() => { setField(f.key, generatePassword({ length: 20, symbols: true })); setShow((s) => ({ ...s, [f.key]: true })); }}
                    className="whitespace-nowrap rounded-lg border border-brand-300 bg-brand-50 px-3 text-sm text-brand-700 hover:bg-brand-100">Generate</button>
                )}
              </div>
            )}
            {f.password && v && (
              <p className="mt-1 text-xs text-slate-500">Strength: <b>{strength(v).label}</b></p>
            )}
          </div>
        );
      })}

      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      <div className="flex gap-3">
        <button type="button" onClick={onCancel} className="rounded-xl border border-slate-300 px-4 py-2 font-medium hover:bg-slate-100">Cancel</button>
        <button type="submit" disabled={busy} className="flex-1 rounded-xl bg-brand-600 py-2 font-semibold text-white hover:bg-brand-500 disabled:opacity-50">
          {busy ? "Encrypting & saving…" : "Save"}
        </button>
      </div>
    </form>
  );
}
