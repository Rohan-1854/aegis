"use client";

import { useState } from "react";
import { sitesApi, type Site } from "@/lib/sites/api";

function Copy({ value }: { value: string }) {
  const [done, setDone] = useState(false);
  return (
    <span className="flex items-center gap-2">
      <code className="min-w-0 flex-1 break-all rounded bg-white px-2 py-1 text-xs">{value}</code>
      <button type="button" onClick={async () => { await navigator.clipboard.writeText(value).then(() => setDone(true), () => {}); }}
        className="shrink-0 rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-100">{done ? "Copied" : "Copy"}</button>
    </span>
  );
}

export function VerifyBox({ site, onVerified }: { site: Site; onVerified: (s: Site) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!site.verify) return null;
  const v = site.verify;

  async function check() {
    setBusy(true);
    setError(null);
    try {
      onVerified(await sitesApi.verify(site.id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't verify yet.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <details className="mt-4 rounded-xl border border-slate-200 bg-slate-50 p-4 text-sm">
      <summary className="cursor-pointer font-medium">Verify you own {site.host} (unlocks the exposed-files check)</summary>
      <p className="mt-3 text-slate-600">Do <b>one</b> of these, then press Check:</p>
      <div className="mt-3 grid gap-4 md:grid-cols-2">
        <div>
          <p className="font-medium">Option A: DNS record</p>
          <p className="mt-1 text-xs text-slate-500">In your domain provider, add a TXT record:</p>
          <p className="mt-2 text-xs text-slate-500">Name</p><Copy value={v.dns_name} />
          <p className="mt-2 text-xs text-slate-500">Value</p><Copy value={v.dns_value} />
        </div>
        <div>
          <p className="font-medium">Option B: a file on your site</p>
          <p className="mt-1 text-xs text-slate-500">Upload a plain-text file so this address shows the line below:</p>
          <p className="mt-2 text-xs text-slate-500">Address</p><Copy value={v.file_url} />
          <p className="mt-2 text-xs text-slate-500">Contents</p><Copy value={v.file_body} />
        </div>
      </div>
      <button disabled={busy} onClick={check}
        className="mt-4 rounded-lg bg-slate-900 px-4 py-2 font-medium text-white hover:bg-slate-700 disabled:opacity-50">
        {busy ? "Checking…" : "Check"}
      </button>
      {error && <p role="alert" className="mt-2 text-red-700">{error}</p>}
    </details>
  );
}
