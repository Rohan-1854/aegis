export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    ...init,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(init.headers ?? {}) },
  });
  if (!res.ok) {
    let msg = "Something went wrong. Please try again.";
    try {
      const body = await res.json();
      if (typeof body.detail === "string") msg = body.detail;
      else if (Array.isArray(body.detail) && body.detail[0]?.msg) msg = String(body.detail[0].msg).replace(/^Value error, /, "");
    } catch {}
    throw new ApiError(res.status, msg);
  }
  return res.json() as Promise<T>;
}

export type Severity = "high" | "medium" | "low";

export interface Signal {
  id: string;
  severity: Severity;
  title: string;
  explanation: string;
  evidence: string | null;
}

export interface ScanResult {
  verdict: "likely_scam" | "suspicious" | "no_red_flags";
  score: number;
  headline: string;
  summary: string;
  signals: Signal[];
  urls: { url: string; host: string; registered_domain: string; flags: string[] }[];
  advice: string[];
  input_kind: "email" | "message" | "qr";
  online: OnlineStatus | null;
}

export interface OnlineStatus {
  checked: boolean;
  reason?: "nothing_to_check" | "disabled" | "unavailable" | "opted_out";
  domains?: Record<string, { created: string | null; age_days: number | null; registrar: string | null; error: string | null }>;
  short_links?: { url: string; chain: string[]; destination: string | null; error: string | null }[];
  safe_browsing?: boolean;
}

export interface Me {
  id: string;
  username: string;
  display_name: string;
  passkeys: { id: string; nickname: string; created_at: string; last_used_at: string | null }[];
}

export interface ActivityItem {
  id: number;
  action: string;
  description: string;
  outcome: "success" | "failure";
  ip: string | null;
  user_agent: string | null;
  at: string;
}
