"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ReportCard } from "@/components/sites/SiteReport";
import { ApiError } from "@/lib/api";
import { codeApi, type CodeRepo, type CodeReport } from "@/lib/code/api";
import { GRADE_STYLE } from "@/lib/sites/api";

export default function CodeGuardPage() {
  const router = useRouter();
  const [repos, setRepos] = useState<CodeRepo[] | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [report, setReport] = useState<CodeReport | null>(null);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    codeApi.list().then((list) => {
      setRepos(list);
      const first = list.find((x) => x.last) ?? list[0];
      if (first) setSelected(first.id);
    }).catch((e) => {
      if (e instanceof ApiError && e.status === 401) router.replace("/login?next=/code");
      else setError("Couldn't load your repositories.");
    });
  }, [router]);

  useEffect(() => {
    let live = true;
    const repo = repos?.find((x) => x.id === selected);
    if (!repo?.last) return;
    codeApi.report(repo.id).then((r) => live && setReport(r)).catch(() => {});
    return () => { live = false; };
  }, [selected, repos]);

  const current = repos?.find((x) => x.id === selected) ?? null;
  const shown = report && current && report.repo.toLowerCase() === current.repo.toLowerCase() ? report : null;

  function upsert(x: CodeRepo) {
    setRepos((l) => (l ? (l.some((y) => y.id === x.id) ? l.map((y) => (y.id === x.id ? x : y)) : [...l, x]) : [x]));
  }

  async function scan(repo: CodeRepo) {
    setBusy(`Checking ${repo.repo}… big repositories can take a minute or two.`);
    setError(null);
    try {
      const r = await codeApi.scan(repo.id);
      setReport(r);
      upsert({ ...repo, repo: r.repo, last: { score: r.score, grade: r.grade, at: r.scanned_at } });
    } catch (e) {
      setError(e instanceof Error ? e.message : "The check failed.");
    } finally {
      setBusy(null);
    }
  }

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (!input.trim()) return;
    setError(null);
    try {
      const x = await codeApi.add(input);
      upsert(x);
      setSelected(x.id);
      setReport(null);
      setInput("");
      await scan(x);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't add that repository.");
    }
  }

  async function remove(repo: CodeRepo) {
    if (!window.confirm(`Remove ${repo.repo} and its check history?`)) return;
    await codeApi.remove(repo.id);
    setRepos((l) => l?.filter((x) => x.id !== repo.id) ?? null);
    if (selected === repo.id) { setSelected(null); setReport(null); }
  }

  return (
    <main className="mx-auto max-w-5xl px-4 py-10">
      <h1 className="text-3xl font-bold">Code Guard</h1>
      <p className="mt-2 text-slate-600">
        A security check-up for a GitHub repository: leaked passwords and keys, dependencies with known vulnerabilities,
        unsafe GitHub Actions workflows and basic security housekeeping, with plain-language fixes.
      </p>

      <form onSubmit={add} className="mt-6 flex flex-wrap gap-2">
        <input value={input} onChange={(e) => setInput(e.target.value)} placeholder="owner/repository or https://github.com/owner/repository"
          aria-label="GitHub repository" className="min-w-0 flex-1 rounded-lg border border-slate-300 px-3 py-2 outline-none focus:border-indigo-500" />
        <button disabled={!!busy} className="rounded-lg bg-indigo-600 px-5 py-2 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">
          Add &amp; check
        </button>
      </form>
      <p className="mt-2 text-xs text-slate-500">
        Public repositories only for now. We read a snapshot of the default branch and never run its code.
        Found secrets are shown partly hidden.
      </p>

      {busy && <p role="status" className="mt-4 rounded-lg bg-indigo-50 p-3 text-sm text-indigo-900">{busy}</p>}
      {error && <p role="alert" className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-800">{error}</p>}

      {repos && repos.length > 0 && (
        <div className="mt-8 flex flex-wrap gap-2">
          {repos.map((x) => (
            <button key={x.id} onClick={() => setSelected(x.id)}
              className={`flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm ${x.id === selected ? "border-indigo-500 bg-indigo-50" : "border-slate-300 bg-white hover:bg-slate-50"}`}>
              {x.last && <span className={`grid h-5 w-5 place-items-center rounded text-xs font-bold text-white ${GRADE_STYLE[x.last.grade] ?? "bg-slate-500"}`}>{x.last.grade}</span>}
              {x.repo}
            </button>
          ))}
        </div>
      )}

      {current && (
        <section className="mt-6 rounded-2xl border border-slate-200 bg-white p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-xl font-semibold">
              <a href={current.url} target="_blank" rel="noopener noreferrer" className="hover:underline">{current.repo} ↗</a>
            </h2>
            <div className="flex gap-2">
              <button disabled={!!busy} onClick={() => scan(current)}
                className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50">
                {current.last ? "Check again" : "Check now"}
              </button>
              <button onClick={() => remove(current)} className="rounded-lg border border-red-200 px-3 py-2 text-sm text-red-700 hover:bg-red-50">Remove</button>
            </div>
          </div>
          <div className="mt-6">
            {shown ? (
              <ReportCard report={shown} note={
                <p className="mt-4 text-xs text-slate-500">
                  Branch <code>{shown.branch}</code> · {shown.files} files · {shown.packages} packages checked
                  {shown.skipped > 0 && ` · ${shown.skipped} large or binary files skipped`}. Rechecked automatically every week.
                </p>
              } />
            ) : !busy && <p className="text-slate-500">{current.last ? "Loading report…" : "Not checked yet."}</p>}
          </div>
        </section>
      )}

      {repos && repos.length === 0 && !busy && (
        <p className="mt-10 text-center text-slate-500">Add a GitHub repository above to get its security check-up.</p>
      )}
    </main>
  );
}
