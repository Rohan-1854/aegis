"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { SiteReportView } from "@/components/sites/SiteReport";
import { VerifyBox } from "@/components/sites/VerifyBox";
import { ApiError } from "@/lib/api";
import { GRADE_STYLE, sitesApi, type Site, type SiteReport } from "@/lib/sites/api";

export default function SitesPage() {
  const router = useRouter();
  const [sites, setSites] = useState<Site[] | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [report, setReport] = useState<SiteReport | null>(null);
  const [host, setHost] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    sitesApi.list().then((list) => {
      setSites(list);
      const first = list.find((s) => s.last) ?? list[0];
      if (first) setSelected(first.id);
    }).catch((e) => {
      if (e instanceof ApiError && e.status === 401) router.replace("/login?next=/sites");
      else setError("Couldn't load your websites.");
    });
  }, [router]);

  useEffect(() => {
    let live = true;
    const site = sites?.find((s) => s.id === selected);
    if (!site?.last) return;
    sitesApi.report(site.id).then((r) => live && setReport(r)).catch(() => {});
    return () => { live = false; };
  }, [selected, sites]);

  const current = sites?.find((s) => s.id === selected) ?? null;
  const shownReport = report && current && report.host === current.host ? report : null;

  function upsert(s: Site) {
    setSites((list) => (list ? (list.some((x) => x.id === s.id) ? list.map((x) => (x.id === s.id ? s : x)) : [...list, s]) : [s]));
  }

  async function scan(site: Site) {
    setBusy(`Scanning ${site.host}… this takes up to a minute.`);
    setError(null);
    try {
      const r = await sitesApi.scan(site.id);
      setReport(r);
      upsert({ ...site, last: { score: r.score, grade: r.grade, at: r.scanned_at, deep: r.deep } });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan failed.");
    } finally {
      setBusy(null);
    }
  }

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (!host.trim()) return;
    setError(null);
    try {
      const s = await sitesApi.add(host);
      upsert(s);
      setSelected(s.id);
      setReport(null);
      setHost("");
      await scan(s);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't add that website.");
    }
  }

  async function remove(site: Site) {
    if (!window.confirm(`Remove ${site.host} and its scan history?`)) return;
    setError(null);
    try {
      await sitesApi.remove(site.id);
    } catch (e) {
      return setError(e instanceof Error ? e.message : "Couldn't remove that website.");
    }
    setSites((list) => list?.filter((s) => s.id !== site.id) ?? null);
    if (selected === site.id) { setSelected(null); setReport(null); }
  }

  return (
    <main className="mx-auto max-w-5xl px-4 py-10">
      <h1 className="text-3xl font-bold">Site Scan</h1>
      <p className="mt-2 text-slate-600">
        A security report card for your website: HTTPS, browser protections, email spoofing, domain settings and exposed files,
        with plain-language fixes.
      </p>

      <form onSubmit={add} className="mt-6 flex flex-wrap gap-2">
        <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="yourbusiness.com" aria-label="Website address"
          className="min-w-0 flex-1 rounded-lg border border-slate-300 px-3 py-2 outline-none focus:border-brand-500" />
        <button disabled={!!busy} className="rounded-lg bg-brand-600 px-5 py-2 font-semibold text-white hover:bg-brand-500 disabled:opacity-50">
          Add &amp; scan
        </button>
      </form>
      <p className="mt-2 text-xs text-slate-500">
        Only scan websites you own or run. Without verification we only make the same requests any visitor&apos;s browser would.
      </p>

      {busy && <p role="status" className="mt-4 rounded-lg bg-brand-50 p-3 text-sm text-brand-900">{busy}</p>}
      {error && <p role="alert" className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-800">{error}</p>}

      {sites && sites.length > 0 && (
        <div className="mt-8 flex flex-wrap gap-2">
          {sites.map((s) => (
            <button key={s.id} onClick={() => setSelected(s.id)}
              className={`flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm ${s.id === selected ? "border-brand-500 bg-brand-50" : "border-slate-300 bg-white hover:bg-slate-50"}`}>
              {s.last && <span className={`grid h-5 w-5 place-items-center rounded text-xs font-bold text-white ${GRADE_STYLE[s.last.grade] ?? "bg-slate-500"}`}>{s.last.grade}</span>}
              {s.host}
              {s.verified && <span title="Ownership verified" className="text-emerald-600">✓</span>}
            </button>
          ))}
        </div>
      )}

      {current && (
        <section className="mt-6 rounded-2xl border border-slate-200 bg-white p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-xl font-semibold">{current.host}</h2>
            <div className="flex gap-2">
              <button disabled={!!busy} onClick={() => scan(current)}
                className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50">
                {current.last ? "Scan again" : "Scan now"}
              </button>
              <button onClick={() => remove(current)} className="rounded-lg border border-red-200 px-3 py-2 text-sm text-red-700 hover:bg-red-50">Remove</button>
            </div>
          </div>
          <VerifyBox site={current} onVerified={(s) => upsert(s)} />
          {current.verified && (
            <p className="mt-3 text-sm text-emerald-700">✓ Ownership verified ({current.verified_method === "dns" ? "DNS record" : "file"}). Scans include the exposed-files check.</p>
          )}
          <div className="mt-6">
            {shownReport ? <SiteReportView report={shownReport} verified={current.verified} />
              : !busy && <p className="text-slate-500">{current.last ? "Loading report…" : "Not scanned yet."}</p>}
          </div>
        </section>
      )}

      {sites && sites.length === 0 && !busy && (
        <p className="mt-10 text-center text-slate-500">Add your website above to get its report card.</p>
      )}
    </main>
  );
}
