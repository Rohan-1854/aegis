import type { OnlineStatus, ScanResult, Severity } from "@/lib/api";

function hostOf(url: string) {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

function ageText(days: number) {
  if (days < 1) return "created today";
  if (days < 60) return `created ${days} day${days === 1 ? "" : "s"} ago`;
  if (days < 730) return `about ${Math.round(days / 30)} months old`;
  return `${Math.floor(days / 365)} years old`;
}

function OnlineChecks({ online }: { online: OnlineStatus | null }) {
  if (!online) return null;
  if (!online.checked) {
    if (online.reason !== "unavailable") return null;
    return (
      <p className="mt-6 rounded-xl bg-white/70 p-3 text-sm text-slate-600">
        Online checks are unavailable right now, so this result is based on the message alone.
      </p>
    );
  }
  const domains = Object.entries(online.domains ?? {});
  const links = online.short_links ?? [];
  if (!domains.length && !links.length) return null;
  return (
    <div className="mt-6 rounded-xl bg-white p-4 text-sm shadow-sm">
      <h3 className="font-semibold">Online checks</h3>
      <ul className="mt-2 space-y-1.5">
        {domains.map(([d, info]) => (
          <li key={d} className="break-all">
            <span className="font-mono">{d}</span>{" "}
            {info.age_days != null ? (
              <span className={info.age_days <= 30 ? "font-semibold text-red-700" : info.age_days <= 180 ? "text-amber-700" : "text-slate-600"}>
                · {ageText(info.age_days)}{info.created ? ` (${info.created})` : ""}
              </span>
            ) : (
              <span className="text-slate-500">· registration date not available</span>
            )}
          </li>
        ))}
        {links.map((l) => (
          <li key={l.url} className="break-all">
            <span className="font-mono">{l.url}</span>{" "}
            {l.destination ? (
              <span className="text-slate-700">→ really goes to <b className="font-mono">{hostOf(l.destination)}</b></span>
            ) : (
              <span className="text-slate-500">· {l.error === "link_removed" ? "link has been removed" : "couldn't see where it leads"}</span>
            )}
          </li>
        ))}
      </ul>
      <p className="mt-2 text-xs text-slate-500">We looked these up without opening the websites themselves.</p>
    </div>
  );
}

const VERDICT_STYLE = {
  likely_scam: { box: "border-signal bg-red-50", badge: "bg-signal [clip-path:polygon(30%_0,70%_0,100%_30%,100%_70%,70%_100%,30%_100%,0_70%,0_30%)]", icon: "✕", label: "Scam" },
  suspicious: { box: "border-amber-700 bg-amber-50", badge: "bg-amber-700", icon: "!", label: "Suspicious" },
  // Never a tick or green: finding nothing is not a promise that it is safe.
  no_red_flags: { box: "border-ink bg-white", badge: "bg-ink", icon: "?", label: "No warning signs found" },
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
    <section className={`border-4 p-5 ${v.box}`}>
      <div className="flex items-start gap-4">
        <span aria-hidden className={`grid h-12 w-12 shrink-0 place-items-center text-2xl font-bold text-white ${v.badge}`}>
          {v.icon}
        </span>
        <div className="flex-1">
          <p className="text-sm font-semibold text-slate-700">
            {result.verdict === "no_red_flags" && result.signals.length > 0 ? "Something to check" : v.label} · risk {result.score}/100 · {{ email: "email", message: "message", qr: "QR code" }[result.input_kind]} checked
          </p>
          <h2 className="mt-1 text-3xl leading-none font-bold tracking-tight">{result.headline}</h2>
          <p className="mt-1 text-slate-700">{result.summary}</p>
        </div>
      </div>

      {result.signals.length > 0 && (
        <div className="mt-6">
          <h3 className="font-semibold">{result.verdict === "no_red_flags" ? "What we noticed" : "Why we think so"}</h3>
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

      <OnlineChecks online={result.online} />

      {result.urls.length > 0 && (
        <details className="mt-6 text-sm">
          <summary className="cursor-pointer font-medium text-slate-700">Links found ({result.urls.length})</summary>
          <ul className="mt-2 space-y-1">
            {result.urls.map((u, i) => (
              <li key={i} className="break-all font-mono text-xs">
                {/* Shown as text only, never as a clickable link. */}
                <span className="text-slate-800">{u.registered_domain || u.host || u.url}</span>
                <span className="text-slate-500"> · {u.flags.length ? u.flags.join(", ") : "no issues found"}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
