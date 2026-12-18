import { api, ApiError } from "../api";

export type CheckStatus = "pass" | "warn" | "fail" | "info";
export type Category = "https" | "headers" | "email" | "dns" | "exposure";

export interface SiteCheck {
  id: string;
  category: Category;
  status: CheckStatus;
  severity: "high" | "medium" | "low";
  title: string;
  detail: string;
  fix: string | null;
}

export interface SiteReport {
  id: string;
  host: string;
  domain: string;
  deep: boolean;
  score: number;
  grade: string;
  scanned_at: string;
  categories: Record<Category, string>;
  checks: SiteCheck[];
}

export interface Site {
  id: string;
  host: string;
  verified: boolean;
  verified_method: "dns" | "file" | null;
  verify: { token: string; dns_name: string; dns_value: string; file_url: string; file_body: string } | null;
  last: { score: number; grade: string; at: string; deep: boolean } | null;
}

const s = (id: string) => `/api/sites/${encodeURIComponent(id)}`;

export const sitesApi = {
  list: () => api<Site[]>("/api/sites"),
  add: (host: string) => api<Site>("/api/sites", { method: "POST", body: JSON.stringify({ host }) }),
  remove: async (id: string) => {
    const res = await fetch(s(id), { method: "DELETE", credentials: "same-origin" });
    if (!res.ok && res.status !== 404) throw new ApiError(res.status, "Couldn't remove that website.");
  },
  verify: (id: string) => api<Site>(`${s(id)}/verify`, { method: "POST" }),
  scan: (id: string) => api<SiteReport>(`${s(id)}/scan`, { method: "POST" }),
  report: (id: string) => api<SiteReport>(`${s(id)}/report`),
};

/** Order checks worst-first within a category: fail, warn, info, pass; high severity before low. */
export function sortChecks<T extends Pick<SiteCheck, "status" | "severity">>(checks: T[]): T[] {
  const st: Record<CheckStatus, number> = { fail: 0, warn: 1, info: 2, pass: 3 };
  const sv = { high: 0, medium: 1, low: 2 };
  return [...checks].sort((a, b) => st[a.status] - st[b.status] || sv[a.severity] - sv[b.severity]);
}

export function summarize(checks: Pick<SiteCheck, "status">[]) {
  return {
    fail: checks.filter((c) => c.status === "fail").length,
    warn: checks.filter((c) => c.status === "warn").length,
    pass: checks.filter((c) => c.status === "pass").length,
  };
}

export const GRADE_STYLE: Record<string, string> = {
  A: "bg-emerald-600", B: "bg-lime-600", C: "bg-amber-500", D: "bg-orange-600", F: "bg-red-600",
};
