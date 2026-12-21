"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api, ApiError, type Me } from "../lib/api";
import { alertsApi } from "../lib/alerts/api";

const AUTH_EVENT = "aegis:auth-changed";
const ALERTS_EVENT = "aegis:alerts-changed";
const SESSION_CHANNEL = "aegis:session";
const SIGNED_OUT = "signed-out"; // the only message ever sent: a fixed signal, no user data

/** Call after alerts are read so the bell updates. */
export function notifyAlertsChanged() {
  window.dispatchEvent(new Event(ALERTS_EVENT));
}

/** Call after sign-in / sign-out so the nav re-reads the session. */
export function notifyAuthChanged() {
  window.dispatchEvent(new Event(AUTH_EVENT));
}

/** Call after sign-out: also tells this browser's other Aegis tabs to clear what they show. */
export function notifySignedOut() {
  notifyAuthChanged();
  if (typeof BroadcastChannel === "undefined") return; // other tabs still check when they are next shown
  const channel = new BroadcastChannel(SESSION_CHANNEL);
  channel.postMessage(SIGNED_OUT);
  channel.close();
}

export function Nav() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [unread, setUnread] = useState<{ count: number; high: number }>({ count: 0, high: 0 });

  useEffect(() => {
    let userId: string | undefined; // who this tab last saw signed in
    const load = () => api<Me>("/api/auth/me").then((m) => { userId = m.id; setMe(m); }).catch((e) => {
      if (e instanceof ApiError && e.status === 401) userId = undefined;
      setMe(null);
    });
    // A suspended tab can miss the broadcast, so ask the server again when it is shown.
    // Only a definite answer (signed out, or someone else) clears it; a network error doesn't.
    const recheck = async () => {
      const before = userId;
      if (document.visibilityState !== "visible" || !before) return;
      try {
        if ((await api<Me>("/api/auth/me")).id === before) return;
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 401)) return;
      }
      if (userId === before) notifyAuthChanged();
    };
    const channel = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel(SESSION_CHANNEL);
    if (channel) channel.onmessage = (e) => { if (e.data === SIGNED_OUT) notifyAuthChanged(); };
    load();
    window.addEventListener(AUTH_EVENT, load);
    window.addEventListener("pageshow", recheck);
    document.addEventListener("visibilitychange", recheck);
    return () => {
      channel?.close();
      window.removeEventListener(AUTH_EVENT, load);
      window.removeEventListener("pageshow", recheck);
      document.removeEventListener("visibilitychange", recheck);
    };
  }, []);

  useEffect(() => {
    if (!me) return;
    let live = true;
    const poll = () => alertsApi.unread().then((u) => live && setUnread(u)).catch(() => {});
    poll();
    const t = window.setInterval(poll, 60_000);
    window.addEventListener(ALERTS_EVENT, poll);
    return () => { live = false; window.clearInterval(t); window.removeEventListener(ALERTS_EVENT, poll); };
  }, [me]);

  return (
    <header className="border-b border-slate-200 bg-white print:hidden">
      <nav className="mx-auto flex max-w-5xl items-center justify-between px-4 py-3">
        <Link href="/" className="flex items-center gap-2 font-semibold text-slate-900">
          <span aria-hidden className="grid h-8 w-8 place-items-center rounded-lg bg-indigo-600 text-white">◆</span>
          Aegis
        </Link>
        <div className="flex items-center gap-4 text-sm">
          <Link href="/" className="text-slate-600 hover:text-slate-900">Scam Check</Link>
          {me && <Link href="/vault" className="text-slate-600 hover:text-slate-900">Vault</Link>}
          {me && <Link href="/sites" className="text-slate-600 hover:text-slate-900">Site Scan</Link>}
          {me && <Link href="/code" className="text-slate-600 hover:text-slate-900">Code Guard</Link>}
          {me && (
            <Link href="/alerts" aria-label={`Alerts${unread.count ? `, ${unread.count} unread` : ""}`} className="relative text-slate-600 hover:text-slate-900">
              <span aria-hidden>🔔</span>
              {unread.count > 0 && (
                <span className={`absolute -right-2.5 -top-2 min-w-4 rounded-full px-1 text-center text-[10px] font-bold leading-4 text-white ${unread.high ? "bg-red-600" : "bg-indigo-600"}`}>
                  {unread.count > 9 ? "9+" : unread.count}
                </span>
              )}
            </Link>
          )}
          {me ? (
            <Link href="/dashboard" className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-700">
              {me.display_name}
            </Link>
          ) : me === null ? (
            <Link href="/login" className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-700">
              Sign in
            </Link>
          ) : null}
        </div>
      </nav>
    </header>
  );
}
