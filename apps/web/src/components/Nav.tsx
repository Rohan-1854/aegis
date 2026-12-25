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

const LINK = "inline-flex min-h-11 items-center underline-offset-8 hover:underline";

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
    <header className="site-nav bg-ink text-white print:hidden">
      <nav className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-x-6 px-4 py-2">
        <Link href="/" className="flex min-h-11 items-center gap-2 text-xl font-bold">
          <svg aria-hidden="true" width="26" height="26" viewBox="0 0 26 26"><path d="M8 0h10l8 8v10l-8 8H8l-8-8V8z" fill="currentColor" /></svg>
          Aegis
        </Link>
        <div className="flex flex-wrap items-center gap-x-5 text-base font-semibold">
          <Link href="/" className={LINK}>Scam Check</Link>
          {me && <Link href="/vault" className={LINK}>Vault</Link>}
          {me && <Link href="/sites" className={LINK}>Site Scan</Link>}
          {me && <Link href="/code" className={LINK}>Code Guard</Link>}
          {me && (
            <Link href="/alerts" aria-label={`Alerts${unread.count ? `, ${unread.count} unread` : ""}`} className={`relative ${LINK}`}>
              <svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4"><path d="M6 17V10a6 6 0 0 1 12 0v7l2 2H4zM10 22h4" /></svg>
              {unread.count > 0 && (
                <span className={`absolute -right-2.5 top-0.5 min-w-5 px-1 text-center text-xs font-bold leading-5 ${unread.high ? "bg-signal text-white" : "bg-white text-ink"}`}>
                  {unread.count > 9 ? "9+" : unread.count}
                </span>
              )}
            </Link>
          )}
          {me ? (
            <Link href="/dashboard" className="inline-flex min-h-11 items-center bg-white px-4 text-ink hover:bg-brand-100">
              {me.display_name}
            </Link>
          ) : me === null ? (
            <Link href="/login" className="inline-flex min-h-11 items-center bg-white px-4 text-ink hover:bg-brand-100">
              Sign in
            </Link>
          ) : null}
        </div>
      </nav>
    </header>
  );
}
