import type { ScanResult, Severity } from "@/lib/api";

const VERDICT_STYLE = {
  likely_scam: { box: "border-red-300 bg-red-50", badge: "bg-red-600", icon: "✕", label: "Scam" },
  suspicious: { box: "border-amber-300 bg-amber-50", badge: "bg-amber-500", icon: "!", label: "Suspicious" },
  no_red_flags: { box: "border-emerald-300 bg-emerald-50", badge: "bg-emerald-600", icon: "✓", label: "Looks OK" },
} as const;

const SEV_STYLE: Record<Severity, string> = {
  high: "bg-red-100 text-red-800",
  medium: "bg-amber-100 text-amber-800",
  low: "bg-slate-100 text-slate-700",
};

const SEV_LABEL: Record<Severity, string> = { high: "Serious", medium: "Warning", low: "Minor" };

export function ScamResult({ result }: { result: ScanResult }) {
  const v = VERDICT_STYLE[result.verdict];
  return (
    <section aria-live="polite" className={`mt-6 rounded-2xl border-2 p-6 ${v.box}`}>
      <div className="flex items-start gap-4">
        <span aria-hidden className={`grid h-12 w-12 shrink-0 place-items-center rounded-full text-2xl font-bold text-white ${v.badge}`}>
          {v.icon}
        </span>
        <div className="flex-1">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            {v.label} · risk {result.score}/100 · {result.input_kind === "email" ? "email" : "message"} checked
          </p>
          <h2 className="mt-1 text-2xl font-bold">{result.headline}</h2>
          <p className="mt-1 text-slate-700">{result.summary}</p>
        </div>
      </div>

      {result.signals.length > 0 && (
        <div className="mt-6">
          <h3 className="font-semibold">Why we think so</h3>
          <ul className="mt-3 space-y-3">
            {result.signals.map((s) => (
              <li key={s.id} className="rounded-xl bg-white p-4 shadow-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-full px-2 py-0.5 text-xs font-semibold ${SEV_STYLE[s.severity]}`}>{SEV_LABEL[s.severity]}</span>
                  <span className="font-medium">{s.title}</span>
                </div>
                <p className="mt-1 text-sm text-slate-600">{s.explanation}</p>
                {s.evidence && (
                  <p className="mt-2 break-all font-mono text-xs text-slate-500">Found: {s.evidence}</p>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="mt-6">
        <h3 className="font-semibold">What to do</h3>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-700">
          {result.advice.map((a) => (
            <li key={a}>{a}</li>
          ))}
        </ul>
      </div>

      {result.urls.length > 0 && (
        <details className="mt-6 text-sm">
          <summary className="cursor-pointer font-medium text-slate-700">Links found ({result.urls.length})</summary>
          <ul className="mt-2 space-y-1">
            {result.urls.map((u) => (
              <li key={u.url} className="break-all font-mono text-xs">
                {/* Shown as text only, never as a clickable link. */}
                <span className="text-slate-800">{u.registered_domain || u.host}</span>
                <span className="text-slate-500"> · {u.flags.length ? u.flags.join(", ") : "no issues found"}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
