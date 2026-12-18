import { api, ApiError } from "../api";
import type { Report } from "../../components/sites/SiteReport";

export interface CodeReport extends Report {
  id: string;
  repo: string;
  branch: string;
  files: number;
  skipped: number;
  packages: number;
}

export interface CodeRepo {
  id: string;
  repo: string;
  url: string;
  last: { score: number; grade: string; at: string } | null;
}

const r = (id: string) => `/api/code/${encodeURIComponent(id)}`;

export const codeApi = {
  list: () => api<CodeRepo[]>("/api/code"),
  add: (repo: string) => api<CodeRepo>("/api/code", { method: "POST", body: JSON.stringify({ repo }) }),
  remove: async (id: string) => {
    const res = await fetch(r(id), { method: "DELETE", credentials: "same-origin" });
    if (!res.ok && res.status !== 404) throw new ApiError(res.status, "Couldn't remove that repository.");
  },
  scan: (id: string) => api<CodeReport>(`${r(id)}/scan`, { method: "POST" }),
  report: (id: string) => api<CodeReport>(`${r(id)}/report`),
};
