"use client";

import { useEffect, useRef, useState } from "react";
import { MAX_FILE_BYTES, PREVIEWABLE } from "@/lib/crypto/files";
import type { Usage } from "@/lib/vault/api";
import type { OpenFile } from "@/lib/vault/items";

interface Props {
  readOnly?: boolean;
  files: OpenFile[];
  usage: Usage | null;
  onAttach: (file: File, onProgress: (done: number, total: number) => void) => Promise<void>;
  onOpen: (file: OpenFile) => Promise<Uint8Array<ArrayBuffer>>;
  onDelete: (file: OpenFile) => Promise<void>;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function Attachments({ readOnly = false, files, usage, onAttach, onOpen, onDelete }: Props) {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<{ id: string; url: string; name: string } | null>(null);

  // Decrypted previews live in blob: URLs; release them as soon as they're not shown.
  useEffect(() => () => { if (preview) URL.revokeObjectURL(preview.url); }, [preview]);

  async function attach(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setError(null);
    if (file.size > MAX_FILE_BYTES) return setError("Files can be up to 25 MB.");
    if (usage && usage.used_bytes + file.size > usage.quota_bytes) return setError("Your vault storage is full. Delete some files to make room.");
    setBusy("Encrypting…");
    try {
      await onAttach(file, (done, total) => setBusy(`Uploading encrypted file… ${Math.round((done / total) * 100)}%`));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't add the file.");
    } finally {
      setBusy(null);
    }
  }

  async function withContent(f: OpenFile, handle: (bytes: Uint8Array<ArrayBuffer>) => void) {
    setError(null);
    setBusy(`Decrypting ${f.meta.name}…`);
    try {
      handle(await onOpen(f));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't open the file.");
    } finally {
      setBusy(null);
    }
  }

  function download(f: OpenFile) {
    return withContent(f, (bytes) => {
      // Always octet-stream: a decrypted HTML/SVG file must never render inside this origin.
      const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = f.meta.name;
      a.rel = "noopener";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    });
  }

  function show(f: OpenFile) {
    if (preview?.id === f.id) return setPreview(null);
    return withContent(f, (bytes) => {
      setPreview({ id: f.id, name: f.meta.name, url: URL.createObjectURL(new Blob([bytes], { type: f.meta.type })) });
    });
  }

  async function remove(f: OpenFile) {
    if (!window.confirm(`Delete "${f.meta.name}"? This can't be undone.`)) return;
    setError(null);
    try {
      if (preview?.id === f.id) setPreview(null);
      await onDelete(f);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't delete the file.");
    }
  }

  return (
    <div className="mt-6 border-t border-slate-100 pt-5">
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-sm font-semibold">Files {files.length > 0 && <span className="font-normal text-slate-500">({files.length})</span>}</h3>
        {!readOnly && <button type="button" disabled={!!busy} onClick={() => input.current?.click()}
          className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-100 disabled:opacity-50">📎 Attach file</button>}
        <input ref={input} type="file" className="hidden" onChange={attach} aria-label="Attach a file" />
      </div>
      <p className="mt-1 text-xs text-slate-500">
        Scans and photos are encrypted on this device before upload. Up to 25 MB each.
        {usage && <> Using {formatBytes(usage.used_bytes)} of {formatBytes(usage.quota_bytes)}.</>}
      </p>

      {files.length > 0 && (
        <ul className="mt-3 divide-y divide-slate-100 rounded-xl border border-slate-200">
          {files.map((f) => (
            <li key={f.id} className="flex flex-wrap items-center gap-2 p-3 text-sm">
              <span aria-hidden>{PREVIEWABLE.has(f.meta.type) ? "🖼️" : "📄"}</span>
              <span className="min-w-0 flex-1">
                <span className="block truncate font-medium">{f.meta.name}</span>
                <span className="text-xs text-slate-500">{formatBytes(f.meta.size)} · added {new Date(f.createdAt).toLocaleDateString()}</span>
              </span>
              {PREVIEWABLE.has(f.meta.type) && (
                <button disabled={!!busy} onClick={() => show(f)} className="rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-100 disabled:opacity-50">
                  {preview?.id === f.id ? "Hide" : "View"}
                </button>
              )}
              <button disabled={!!busy} onClick={() => download(f)} className="rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-100 disabled:opacity-50">Download</button>
              {!readOnly && <button disabled={!!busy} onClick={() => remove(f)} className="rounded border border-red-200 px-2 py-0.5 text-xs text-red-700 hover:bg-red-50 disabled:opacity-50">Delete</button>}
            </li>
          ))}
        </ul>
      )}

      {busy && <p role="status" className="mt-3 text-sm text-indigo-700">{busy}</p>}
      {error && <p role="alert" className="mt-3 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}

      {preview && (
        <figure className="mt-4">
          {/* eslint-disable-next-line @next/next/no-img-element -- decrypted blob: URL, can't go through next/image */}
          <img src={preview.url} alt={preview.name} className="max-h-[480px] w-auto rounded-lg border border-slate-200" />
          <figcaption className="mt-1 text-xs text-slate-500">{preview.name} · decrypted on this device only</figcaption>
        </figure>
      )}
    </div>
  );
}
