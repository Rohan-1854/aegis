import { api, ApiError } from "../api";

export type Severity = "high" | "medium" | "low";

export interface Alert {
  id: string;
  kind: string;
  severity: Severity;
  title: string;
  body: string;
  link: string;
  at: string;
  read: boolean;
  external_suppressed: number;
}

export interface Channel {
  id: string;
  type: "email" | "telegram" | "push";
  label: string;
  address: string | null;
  verified: boolean;
  min_severity: Severity;
  last_error: string | null;
  created_at: string;
  endpoint: string | null;
}

export interface AlertConfig {
  email: boolean;
  telegram: boolean;
  telegram_bot: string | null;
  push_key: string;
}

const post = <T,>(path: string, body?: unknown) => api<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });

export const alertsApi = {
  list: () => api<Alert[]>("/api/alerts"),
  unread: () => api<{ count: number; high: number }>("/api/alerts/unread"),
  markRead: (ids?: string[]) => post<{ marked: number }>("/api/alerts/read", ids ? { ids } : {}),
  test: () => post<{ ok: true }>("/api/alerts/test"),
  config: () => api<AlertConfig>("/api/alerts/config"),
  channels: () => api<Channel[]>("/api/alerts/channels"),
  addEmail: (email: string) => post<{ status: "sending" }>("/api/alerts/channels/email", { email }),
  verify: (id: string, code: string) => post<Channel>(`/api/alerts/channels/${encodeURIComponent(id)}/verify`, { code }),
  resend: (id: string) => post<{ status: "sending" }>(`/api/alerts/channels/${encodeURIComponent(id)}/resend`),
  telegramLink: () => post<{ link: string; expires_at: string }>("/api/alerts/channels/telegram"),
  confirmTelegram: (code: string) => post<{ ok: true }>("/api/alerts/channels/telegram/confirm", { code }),
  addPush: (sub: PushSubscriptionJSON, label: string) =>
    post<Channel>("/api/alerts/channels/push", { endpoint: sub.endpoint, keys: sub.keys, label }),
  setLevel: (id: string, min_severity: Severity) =>
    api<Channel>(`/api/alerts/channels/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ min_severity }) }),
  remove: async (id: string) => {
    const res = await fetch(`/api/alerts/channels/${encodeURIComponent(id)}`, { method: "DELETE", credentials: "same-origin" });
    if (!res.ok && res.status !== 404) throw new ApiError(res.status, "Couldn't remove it.");
  },
};

export function b64uToBytes(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function deviceLabel(ua: string): string {
  const b = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const o = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iPhone/iPad" : /Mac OS/.test(ua) ? "Mac" : /Linux/.test(ua) ? "Linux" : "device";
  return `${b} on ${o}`;
}

export function pushSupported(): boolean {
  return typeof window !== "undefined" && "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
}

/** Subscribe this browser to push alerts and register it with Aegis. */
export async function enablePush(publicKey: string): Promise<Channel> {
  if (!pushSupported()) throw new Error("This browser doesn't support notifications. On iPhone, add Aegis to your Home Screen first.");
  const perm = await Notification.requestPermission();
  if (perm !== "granted") throw new Error("Notifications are blocked for this site. Allow them in your browser's site settings, then try again.");
  const reg = await navigator.serviceWorker.register("/sw.js", { scope: "/" });
  await navigator.serviceWorker.ready;
  const key = b64uToBytes(publicKey);
  let sub = await reg.pushManager.getSubscription();
  if (sub) {
    const current = sub.options.applicationServerKey ? new Uint8Array(sub.options.applicationServerKey) : null;
    if (!current || current.length !== key.length || current.some((v, i) => v !== key[i])) {
      await sub.unsubscribe(); // server key changed
      sub = null;
    }
  }
  sub ??= await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  return alertsApi.addPush(sub.toJSON(), deviceLabel(navigator.userAgent));
}

/** The endpoint of this browser's current subscription, if any (to mark "this device"). */
export async function currentEndpoint(): Promise<string | null> {
  if (!pushSupported()) return null;
  const reg = await navigator.serviceWorker.getRegistration("/");
  return (await reg?.pushManager.getSubscription())?.endpoint ?? null;
}

export async function disablePushHere(): Promise<void> {
  const reg = pushSupported() ? await navigator.serviceWorker.getRegistration("/") : undefined;
  await (await reg?.pushManager.getSubscription())?.unsubscribe();
}
