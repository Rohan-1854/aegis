"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiError } from "@/lib/api";
import { codeApi, CODE_GRADE_STYLE, sortCodeChecks, type CodeProof, type CodeRepo, type CodeReport } from "@/lib/code/api";

const STATUS_TONE = { fail: "bg-red-100 text-red-800", warn: "bg-amber-100 text-amber-800", info: "bg-slate-200 text-slate-700", pass: "bg-emerald-100 text-emerald-800" };
const STATUS_ICON = { fail: "×", warn: "!", info: "i", pass: "✓" };

function ProofCard({ proof, onClose }: { proof: CodeProof; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(proof.body);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <section className="mt-5 rounded-xl border border-indigo-200 bg-indigo-50 p-4" aria-label="Repository verification proof">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="font-semibold text-indigo-950">Add this proof file to the repository</h3>
          <p className="mt-1 text-sm text-indigo-900">Commit the file on the default branch. This code is shown once and expires {new Date(proof.expires_at).toLocaleString()}.</p>
        </div>
        <button onClick={onClose} className="text-sm text-indigo-800 underline">Hide</button>
      </div>
      <p className="mt-3 text-sm">Path: <code className="rounded bg-white px-1">{proof.path}</code></p>
      <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-900 p-3 text-sm text-white">{proof.body.trimEnd()}</pre>
      <button onClick={copy} className="mt-3 rounded-lg bg-indigo-700 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-600">
        {copied ? "Copied" : "Copy proof line"}
      </button>
      <p className="mt-2 text-xs text-indigo-900">Anyone who can read the public repository can see this proof. Keep the file on the default branch; Code Guard checks it before every scan, and removing it stops checks.</p>
    </section>
  );
}

export default function CodeGuardPage() {
  const router = useRouter();
  const [repos, setRepos] = useState<CodeRepo[] | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [report, setReport] = useState<CodeReport | null>(null);
  const [proof, setProof] = useState<{ repoId: string; proof: CodeProof } | null>(null);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [osvOptIn, setOsvOptIn] = useState(false);

  useEffect(() => {
    codeApi.list().then((list) => {
      setRepos(list);
      if (list.length) setSelected(list.find((x) => x.last) ? list.find((x) => x.last)!.id : list[0].id);
    }).catch((e) => {
      if (e instanceof ApiError && e.status === 401) router.replace("/login?next=/code");
      else setError("Couldn't load your repositories.");
    });
  }, [router]);

  useEffect(() => {
    let live = true;
    const repo = repos?.find((x) => x.id === selected);
    if (!repo?.last) return;
    codeApi.report(repo.id).then((r) => { if (live) setReport(r); }).catch(() => {});
    return () => { live = false; };
  }, [selected, repos]);

  const current = repos?.find((x) => x.id === selected) ?? null;
  const shown = report && report.repo.toLowerCase() === current?.repo.toLowerCase()
    && (report.stored === false || !!current.last) ? report : null;

  function upsert(repo: CodeRepo) {
    setRepos((list) => list ? (list.some((x) => x.id === repo.id)
      ? list.map((x) => x.id === repo.id ? repo : x) : [...list, repo]) : [repo]);
  }

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (!input.trim()) return;
    setBusy("Adding repository…"); setError(null); setNotice(null);
    try {
      const repo = await codeApi.add(input);
      upsert(repo); setSelected(repo.id); setProof({ repoId: repo.id, proof: repo.proof }); setInput("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't add that repository.");
    } finally { setBusy(null); }
  }

  async function reissue(repo: CodeRepo) {
    if (!window.confirm("Replace the current proof code? Any earlier code committed to the repository will stop working.")) return;
    setBusy("Creating a new verification proof…"); setError(null); setNotice(null);
    try {
      const updated = await codeApi.reissue(repo.id);
      upsert(updated); setProof({ repoId: repo.id, proof: updated.proof }); setReport(null);
    } catch (e) { setError(e instanceof Error ? e.message : "Couldn't create a proof."); }
    finally { setBusy(null); }
  }

  async function verify(repo: CodeRepo) {
    setBusy("Checking the proof file…"); setError(null); setNotice(null);
    try {
      const updated = await codeApi.verify(repo.id);
      upsert(updated); setProof(null);
      setNotice("Ownership verified. You can now run a check.");
    } catch (e) { setError(e instanceof Error ? e.message : "Couldn't verify the repository."); }
    finally { setBusy(null); }
  }

  async function scan(repo: CodeRepo) {
    setBusy(`Checking ${repo.repo}… large repositories may take a couple of minutes.`); setError(null); setNotice(null);
    try {
      const result = await codeApi.scan(repo.id, osvOptIn);
      setReport(result);
      const list = await codeApi.list(); setRepos(list);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The check failed.");
      if (e instanceof ApiError && (e.status === 403 || e.status === 503)) {
        setReport(null);
        codeApi.list().then(setRepos).catch(() => {});
      }
    }
    finally { setBusy(null); }
  }

  async function remove(repo: CodeRepo) {
    if (!window.confirm(`Remove ${repo.repo} and its check history?`)) return;
    try {
      await codeApi.remove(repo.id);
      setRepos((list) => list?.filter((x) => x.id !== repo.id) ?? null);
      if (selected === repo.id) { setSelected(null); setReport(null); setProof(null); }
    } catch (e) { setError(e instanceof Error ? e.message : "Couldn't remove the repository."); }
  }

  return (
    <main className="mx-auto max-w-5xl px-4 py-10">
      <h1 className="text-3xl font-bold">Code Guard</h1>
      <p className="mt-2 text-slate-600">A security check-up for a public GitHub repository you control: leaked-secret indicators, vulnerable dependencies, workflow risks and basic security practices. Aegis never runs repository code.</p>
      <form onSubmit={add} className="mt-6 flex flex-wrap gap-2">
        <input value={input} onChange={(e) => setInput(e.target.value)} placeholder="owner/repository or https://github.com/owner/repository" aria-label="GitHub repository"
          className="min-w-0 flex-1 rounded-lg border border-slate-300 px-3 py-2 outline-none focus:border-indigo-500" />
        <button disabled={!!busy} className="rounded-lg bg-indigo-600 px-5 py-2 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">Add repository</button>
      </form>
      <p className="mt-2 text-xs text-slate-500">Public repositories only. You must prove control before any source files are read. The proof is a temporary file in the repository.</p>

      {busy && <p role="status" className="mt-4 rounded-lg bg-indigo-50 p-3 text-sm text-indigo-900">{busy}</p>}
      {error && <p role="alert" className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-800">{error}</p>}
      {notice && <p role="status" className="mt-4 rounded-lg bg-emerald-50 p-3 text-sm text-emerald-900">{notice}</p>}
      {proof && <ProofCard proof={proof.proof} onClose={() => setProof(null)} />}

      {repos?.length ? <div className="mt-8 flex flex-wrap gap-2">
        {repos.map((repo) => <button key={repo.id} onClick={() => { setSelected(repo.id); setProof(null); }}
          className={`flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm ${repo.id === selected ? "border-indigo-500 bg-indigo-50" : "border-slate-300 bg-white hover:bg-slate-50"}`}>
          {repo.last?.grade && <span className={`grid h-5 w-5 place-items-center rounded text-xs font-bold text-white ${CODE_GRADE_STYLE[repo.last.grade] ?? "bg-slate-500"}`}>{repo.last.grade}</span>}
          {repo.repo}<span className="text-xs text-slate-500">{repo.state}</span>
        </button>)}
      </div> : null}

      {current && <section className="mt-6 rounded-2xl border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-xl font-semibold"><a href={current.url} target="_blank" rel="noopener noreferrer" className="hover:underline">{current.repo} ↗</a></h2>
          <div className="flex flex-wrap gap-2">
            {current.state === "pending" && <button disabled={!!busy} onClick={() => verify(current)} className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">Verify proof</button>}
            {current.state === "pending" && proof?.repoId !== current.id && <button disabled={!!busy} onClick={() => reissue(current)} className="rounded-lg border border-indigo-200 px-3 py-2 text-sm text-indigo-700 disabled:opacity-50">Replace lost proof code</button>}
            {(current.state === "lost" || current.state === "expired") && <button disabled={!!busy} onClick={() => reissue(current)} className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">Create new proof</button>}
            {(current.state === "verified" || current.state === "unavailable") && <button disabled={!!busy} onClick={() => scan(current)} className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">{current.last ? "Check again" : "Check now"}</button>}
            <button disabled={!!busy} onClick={() => remove(current)} className="rounded-lg border border-red-200 px-3 py-2 text-sm text-red-700 hover:bg-red-50 disabled:opacity-50">Remove</button>
          </div>
        </div>
        {current.state === "pending" && <p className="mt-3 text-sm text-amber-800">Add the proof file and commit it to the default branch, then choose Verify proof.</p>}
        {current.state === "unavailable" && <p className="mt-3 text-sm text-amber-800">The latest check could not reach the scanner. Findings are hidden until a check succeeds.</p>}
        {current.state === "verified" && current.verification_expires_at && <p className="mt-3 text-xs text-slate-500">Verification expires {new Date(current.verification_expires_at).toLocaleDateString()}.</p>}
        {(current.state === "verified" || current.state === "unavailable") && <label className="mt-4 flex items-start gap-2 text-sm text-slate-600">
          <input type="checkbox" checked={osvOptIn} onChange={(e) => setOsvOptIn(e.target.checked)} />
          Send dependency names and versions to OSV.dev to check for known vulnerabilities. This is optional.
        </label>}
        <div className="mt-6">
          {shown ? <>{shown.stored === false && <p className="mb-4 rounded-lg bg-amber-50 p-3 text-sm text-amber-900">This result is shown once and was not saved because it exceeded the 1 MiB report limit. It won’t be available after you leave or reload this page.</p>}<CodeReportView report={shown} /></> : !busy && <p className="text-sm text-slate-500">{current.last ? "No recent verified report is available." : "No check yet."}</p>}
        </div>
      </section>}

      {repos && !repos.length && !busy && <p className="mt-10 text-center text-slate-500">Add a public GitHub repository, then prove control to start.</p>}
    </main>
  );
}

function CodeReportView({ report }: { report: CodeReport }) {
  if (!report.complete) return <div role="status" className="rounded-xl bg-amber-50 p-4 text-amber-900">The check could not finish. It has no grade or partial findings. Try again later.</div>;
  const checks = sortCodeChecks(report.checks);
  return <div>
    <div className="flex flex-wrap items-center gap-5">
      <div className={`grid h-20 w-20 place-items-center rounded-2xl text-4xl font-bold text-white ${CODE_GRADE_STYLE[report.grade ?? ""] ?? "bg-slate-500"}`}>{report.grade}</div>
      <div><p className="text-2xl font-semibold">{report.score} / 100</p>
        <p className="text-xs text-slate-500">Commit <code>{report.commit.slice(0, 12)}</code> · {report.files ?? 0} files checked · {report.packages ?? 0} packages</p>
        <p className="text-xs text-slate-500">Scanned {new Date(report.scanned_at).toLocaleString()}{report.skipped ? ` · ${report.skipped} large or binary files skipped` : ""}</p>
      </div>
    </div>
    {Object.entries(report.categories).map(([category, label]) => {
      const group = checks.filter((check) => check.category === category);
      const findings = group.filter((check) => check.status !== "pass");
      return <section key={category} className="mt-6">
        <h3 className="font-semibold">{label}</h3>
        {findings.length ? <ul className="mt-2 space-y-2">{findings.map((check) => <li key={check.id} className="rounded-xl border border-slate-200 p-4">
          <div className="flex items-start gap-3"><span className={`mt-0.5 grid h-6 w-6 shrink-0 place-items-center rounded-full text-xs font-bold ${STATUS_TONE[check.status]}`}>{STATUS_ICON[check.status]}</span>
            <div className="min-w-0"><p className="font-medium">{check.title}</p>{check.detail && <p className="mt-1 break-words text-sm text-slate-600">{check.detail}</p>}
              {check.fix && <p className="mt-2 break-words rounded-lg bg-indigo-50 p-2 text-sm text-indigo-900"><b>How to fix:</b> {check.fix}</p>}</div>
          </div>
        </li>)}</ul> : <p className="mt-2 text-sm text-emerald-800">All checks passed.</p>}
      </section>;
    })}
  </div>;
}
