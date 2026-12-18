"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api, type Me } from "@/lib/api";

const AUTH_EVENT = "aegis:auth-changed";

/** Call after sign-in / sign-out so the nav re-reads the session. */
export function notifyAuthChanged() {
  window.dispatchEvent(new Event(AUTH_EVENT));
}

export function Nav() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);

  useEffect(() => {
    const load = () => api<Me>("/api/auth/me").then(setMe).catch(() => setMe(null));
    load();
    window.addEventListener(AUTH_EVENT, load);
    return () => window.removeEventListener(AUTH_EVENT, load);
  }, []);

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
