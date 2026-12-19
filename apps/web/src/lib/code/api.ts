import { api, ApiError } from "../api";

export type CodeStatus = "pass" | "warn" | "fail" | "info";
export type CodeCategory = "secrets" | "dependencies" | "workflows" | "hygiene";

export interface CodeCheck {
  id: string;
  category: CodeCategory;
  status: CodeStatus;
  severity: "high" | "medium" | "low";
  title: string;
  detail: string;
  fix: string | null;
}

export interface CodeReport {
  id: string | null;
  stored?: boolean;
  repo: string;
  repo_id: number;
  commit: string;
  scanned_at: string;
  complete: boolean;
  reason?: string;
  categories: Record<CodeCategory, string>;
  score: number | null;
  grade: string | null;
  files?: number;
  skipped?: number;
  packages?: number;
  checks: CodeCheck[];
}

export interface CodeRepo {
  id: string;
  repo: string;
  url: string;
  state: "pending" | "verified" | "unavailable" | "lost" | "expired";
  challenge_expires_at: string;
  verification_expires_at: string | null;
  last: { score: number | null; grade: string | null; complete: boolean; at: string } | null;
}

export interface CodeProof {
  token: string;
  path: string;
  body: string;
  expires_at: string;
}

export type CodeRepoWithProof = CodeRepo & { proof: CodeProof };

const c = (id: string) => `/api/code/${encodeURIComponent(id)}`;

export const codeApi = {
  list: () => api<CodeRepo[]>("/api/code"),
  add: (repo: string) => api<CodeRepoWithProof>("/api/code", { method: "POST", body: JSON.stringify({ repo }) }),
  reissue: (id: string) => api<CodeRepoWithProof>(`${c(id)}/challenge`, { method: "POST" }),
  verify: (id: string) => api<CodeRepo>(`${c(id)}/verify`, { method: "POST" }),
  remove: async (id: string) => {
    const res = await fetch(c(id), { method: "DELETE", credentials: "same-origin" });
    if (!res.ok && res.status !== 404) throw new ApiError(res.status, "Couldn't remove that repository.");
  },
  scan: (id: string, osvOptIn: boolean) => api<CodeReport>(`${c(id)}/scan`, {
    method: "POST", body: JSON.stringify({ osv_opt_in: osvOptIn }),
  }),
  report: (id: string) => api<CodeReport>(`${c(id)}/report`),
};

export const CODE_GRADE_STYLE: Record<string, string> = {
  A: "bg-emerald-600", B: "bg-lime-600", C: "bg-amber-500", D: "bg-orange-600", F: "bg-red-600",
};

export function sortCodeChecks(checks: CodeCheck[]): CodeCheck[] {
  const state: Record<CodeStatus, number> = { fail: 0, warn: 1, info: 2, pass: 3 };
  const severity = { high: 0, medium: 1, low: 2 };
  return [...checks].sort((a, b) => state[a.status] - state[b.status] || severity[a.severity] - severity[b.severity]);
}
