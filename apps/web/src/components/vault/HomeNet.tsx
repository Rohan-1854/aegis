"use client";

import { useEffect, useRef, useState } from "react";
import { answers, checks, empty, homeItem, kinds, parseHome, updates, type Device } from "../../lib/vault/home";
import type { ItemValue } from "../../lib/vault/items";

export type Target = {
  id: string;
  name: string;
  family: boolean;
  readers: () => Promise<{ id: string; name: string }[]>;
  save: (item: ItemValue) => Promise<void>;
};
type Props = { targets: Target[]; item?: ItemValue; readOnly?: boolean };
const input = "min-w-0 rounded-lg border border-slate-300 bg-white p-2 text-sm";
const button = "rounded-lg border border-indigo-200 px-3 py-2 text-sm font-semibold text-indigo-800 disabled:opacity-50";

export function HomeNet({ targets, item, readOnly }: Props) {
  const initial = item ? parseHome(item) : empty();
  if (initial === "invalid") return <p role="alert">This Home Net item is malformed and cannot be opened.</p>;
  if (initial === "newer") return <p>Saved by a newer version of Aegis. Update Aegis to open it.</p>;
  return <InventoryEditor initial={initial} targets={targets} readOnly={readOnly} editing={!!item} />;
}

function InventoryEditor({ initial, targets, readOnly, editing }: Omit<Props,"item"> & {
  initial: ReturnType<typeof empty>; editing: boolean;
}) {
  const [data, setData] = useState(initial);
  const [targetId, setTargetId] = useState("");
  const [audience, setAudience] = useState<Awaited<ReturnType<Target["readers"]>>>();
  const [confirmed, setConfirmed] = useState(false);
  const [message, setMessage] = useState("");
  const [saving, setSaving] = useState(false);
  const generation = useRef(0);
  const target = targets.find(t => t.id === targetId);
  const outstanding = checks.filter(([id]) => ["not yet", "not sure"].includes(data.checklist[id] ?? ""));

  function clear() {
    generation.current++;
    setData(empty());
    setTargetId("");
    setAudience(undefined);
    setConfirmed(false);
    setMessage("");
    setSaving(false);
  }

  useEffect(() => {
    const pending = generation;
    window.addEventListener("pagehide", clear);
    window.addEventListener("aegis:auth-changed", clear);
    return () => {
      pending.current++;
      window.removeEventListener("pagehide", clear);
      window.removeEventListener("aegis:auth-changed", clear);
    };
  }, []);

  async function choose(id: string) {
    const turn = ++generation.current;
    setTargetId(id);
    setConfirmed(false);
    setAudience(undefined);
    setMessage("");
    const selected = targets.find(t => t.id === id);
    if (!selected) return;
    try {
      const names = await selected.readers();
      if (turn === generation.current) setAudience(names);
    } catch {
      if (turn === generation.current) setMessage("Cannot confirm who can read this vault. Select it again to retry.");
    }
  }

  async function save() {
    if (!target || !audience || !confirmed || saving || readOnly) return;
    const value = homeItem(data);
    if (parseHome(value) === "invalid") {
      setMessage("Check field lengths and shorten the inventory to fit 32,767 serialized bytes.");
      return;
    }
    const turn = ++generation.current;
    setSaving(true);
    setConfirmed(false);
    setMessage("");
    try {
      const latest = await target.readers();
      if (turn !== generation.current) return;
      if (JSON.stringify(latest) !== JSON.stringify(audience)) {
        setAudience(latest);
        setMessage("The audience changed. Review the new list before saving.");
        return;
      }
      await target.save(value);
      if (turn !== generation.current) return;
      if (!editing) clear();
      setMessage("Saved in " + target.name + ".");
    } catch {
      if (turn === generation.current) {
        setAudience(undefined);
        setTargetId("");
        setMessage("Could not confirm access or save. Check your vault before trying again.");
      }
    } finally {
      if (turn === generation.current) setSaving(false);
    }
  }

  function change(i: number, fields: Partial<Device>) {
    setData({ ...data, devices: data.devices.map((d,j) => i === j ? { ...d, ...fields } : d) });
  }

  return <section className="mt-4 space-y-5 text-slate-900">
    <p>Keep a manual inventory and review your router settings. Aegis cannot check your router. {readOnly ? "Read-only inventory." : "Changes stay in memory until you choose a vault and confirm."}</p>
    <p className="rounded-lg bg-amber-50 p-3 text-sm">Never type passwords or Wi-Fi keys here. Leaving clears unsaved changes.</p>
    <fieldset disabled={readOnly || saving} className="min-w-0 space-y-3">
      <legend className="font-semibold">Devices · {data.devices.length} / 100</legend>
      {data.devices.map((device,i) => <fieldset key={i} className="grid gap-2 rounded-xl bg-slate-50 p-3 sm:grid-cols-2">
        <legend>Device {i+1}</legend>
        {(["name","location"] as const).map(key => <label key={key} className="grid gap-1 text-sm capitalize">{key}
          <input autoComplete="off" spellCheck={false} className={input} value={device[key]}
            onChange={e => change(i, { [key]: e.target.value })} aria-invalid={device[key].length > 80} />
          {device[key].length > 80 && <span role="alert">Limit this field to 80 characters.</span>}
        </label>)}
        <label className="grid gap-1 text-sm">Kind<select className={input} value={device.kind}
          onChange={e => change(i, { kind: e.target.value as Device["kind"] })}>
          {kinds.map(k => <option key={k}>{k}</option>)}</select></label>
        <label className="grid gap-1 text-sm">Still gets updates?<select className={input} value={device.updates}
          onChange={e => change(i, { updates: e.target.value as Device["updates"] })}>
          {updates.map(k => <option key={k}>{k}</option>)}</select></label>
        {!readOnly && <button className={button} onClick={() => setData({ ...data, devices: data.devices.filter((_,j) => i !== j) })}>Remove device {i+1}</button>}
      </fieldset>)}
      {!readOnly && <button className={button} disabled={data.devices.length >= 100}
        onClick={() => setData({ ...data, devices: [...data.devices, { name: "", kind: "other", location: "", updates: "don't know" }] })}>Add device</button>}
      <h3 className="font-semibold">Router checklist</h3>
      {checks.map(([id, text, url]) => <div key={id} className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 py-2">
        <label className="flex flex-1 flex-wrap items-center justify-between gap-2 text-sm">{text}
          <select className={input} value={data.checklist[id] ?? ""} onChange={e => {
            const checklist = { ...data.checklist };
            if (e.target.value) checklist[id] = e.target.value as typeof answers[number];
            else delete checklist[id];
            setData({ ...data, checklist });
          }}>
            <option value="">Unanswered</option>
            {answers.map(a => <option key={a}>{a}</option>)}
          </select>
        </label>
        <a className="text-sm text-indigo-700 underline" href={url} target="_blank" rel="noreferrer">
          {url.includes("cisa.gov") ? "CISA (archived)" : "NCSC"}</a>
      </div>)}
      <p>Not yet or not sure · {outstanding.length}. Unanswered · {checks.length - Object.keys(data.checklist).length}.</p>
      {outstanding.map(([id,text,url]) => <a key={id} className="block text-sm underline" href={url} target="_blank" rel="noreferrer">{text}</a>)}
    </fieldset>
    {!readOnly && <fieldset disabled={saving} className="space-y-3 rounded-xl bg-indigo-50 p-4">
      <legend className="font-semibold">Optional encrypted save</legend>
      {targets.length ? <label className="grid gap-2">Destination
        <select className={input} value={targetId} onChange={e => void choose(e.target.value)}>
          <option value="">Keep in memory only</option>
          {targets.map(t => <option key={t.id} value={t.id}>{t.name} · {t.family ? "Family" : "Personal"}</option>)}
        </select></label> : <p>Unlock or set up your vault below to save.</p>}
      {target && audience && <>
        <p>{target.family ? "Family members" : "You, plus emergency contacts once access takes effect"} · {audience.map(m => m.name).join(", ") || "no contacts"}. People added later can also read this inventory.</p>
        <label className="block"><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)} /> I reviewed who can read this inventory.</label>
      </>}
      <div className="flex gap-2">
        <button disabled={!target || !confirmed || !audience} className={button} onClick={save}>{editing ? "Save changes" : "Save inventory"}</button>
        <button className={button} onClick={() => { clear(); if (editing) setData(initial); }}>{editing ? "Discard edits" : "Clear"}</button>
      </div>
    </fieldset>}
    <p role="status">{message}</p>
  </section>;
}
