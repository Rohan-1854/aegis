"use client";

import { useState, type ReactNode } from "react";
import { GRADE_STYLE, sortChecks, summarize, type SiteCheck, type SiteReport } from "@/lib/sites/api";

const ICON = { pass: "✓", warn: "!", fail: "✕", info: "i" } as const;
const TONE = {
  pass: "bg-emerald-100 text-emerald-800",
  warn: "bg-amber-100 text-amber-800",
  fail: "bg-red-100 text-red-800",
  info: "bg-slate-200 text-slate-700",
} as const;

/** What every report card needs; Site Scan and Code Guard both produce this shape. */
export interface Report {
  score: number;
  grade: string;
  scanned_at: string;
  categories: Record<string, string>;
  checks: (Omit<SiteCheck, "category"> & { category: string })[];
}

export function SiteReportView({ report, verified }: { report: SiteReport; verified: boolean }) {
  return (
    <ReportCard report={report} note={!report.deep && !verified && (
      <p className="mt-4 rounded-lg bg-slate-100 p-3 text-sm text-slate-700">
        This is a <b>visitor&apos;s-eye</b> scan. Verify you own this site to also check for exposed files
        (like a leaked <code>.env</code> or <code>.git</code> folder).
      </p>
    )} />
  );
}

export function ReportCard({ report, note }: { report: Report; note?: ReactNode }) {
  const [showPassed, setShowPassed] = useState(false);
  const counts = summarize(report.checks);

  return (
    <div>
      <div className="flex flex-wrap items-center gap-5">
        <div className={`grid h-20 w-20 place-items-center rounded-2xl text-4xl font-bold text-white ${GRADE_STYLE[report.grade] ?? "bg-slate-500"}`}>
          {report.grade}
        </div>
        <div>
          <p className="text-2xl font-semibold">{report.score} / 100</p>
          <p className="text-sm text-slate-600">
            {counts.fail} to fix · {counts.warn} to improve · {counts.pass} passed
          </p>
          <p className="text-xs text-slate-500">Scanned {new Date(report.scanned_at).toLocaleString()}</p>
        </div>
        <label className="ml-auto flex items-center gap-2 text-sm text-slate-600">
          <input type="checkbox" checked={showPassed} onChange={(e) => setShowPassed(e.target.checked)} /> Show passed checks
        </label>
      </div>

      {note}

      {Object.keys(report.categories).map((cat) => {
        const all = report.checks.filter((c) => c.category === cat);
        if (!all.length) return null;
        const shown = sortChecks(all).filter((c) => showPassed || c.status !== "pass");
        const ok = all.every((c) => c.status === "pass" || c.status === "info");
        return (
          <section key={cat} className="mt-6">
            <h3 className="flex items-center gap-2 font-semibold">
              {report.categories[cat] ?? cat}
              {ok && <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-xs font-normal text-emerald-800">All good</span>}
            </h3>
            <ul className="mt-2 space-y-2">
              {shown.map((c) => (
                <li key={c.id} className="rounded-xl border border-slate-200 bg-white p-4">
                  <div className="flex items-start gap-3">
                    <span aria-label={c.status} className={`mt-0.5 grid h-6 w-6 shrink-0 place-items-center rounded-full text-xs font-bold ${TONE[c.status]}`}>
                      {ICON[c.status]}
                    </span>
                    <div className="min-w-0">
                      <p className="font-medium">{c.title}</p>
                      {c.detail && <p className="mt-1 break-words text-sm text-slate-600">{c.detail}</p>}
                      {c.fix && c.status !== "pass" && (
                        <p className="mt-2 break-words rounded-lg bg-indigo-50 p-2 text-sm text-indigo-900">
                          <b>How to fix:</b> {c.fix}
                        </p>
                      )}
                    </div>
                  </div>
                </li>
              ))}
              {!shown.length && <li className="text-sm text-slate-500">All {all.length} check(s) passed.</li>}
            </ul>
          </section>
        );
      })}
    </div>
  );
}
