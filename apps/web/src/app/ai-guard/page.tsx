"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { api, type Me } from "../../lib/api";
import { INPUT_LIMIT, review, type Finding } from "../../lib/ai-guard";

const button = "rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50";
const primary = "rounded-lg bg-brand-600 px-4 py-2 font-medium text-white hover:bg-brand-700 disabled:opacity-50";

export default function AiGuard() {
  const [signedIn, setSignedIn] = useState<boolean>();
  const [text, setText] = useState("");
  const [hits, setHits] = useState<Finding[]>();
  const [ack, setAck] = useState(false);
  const [notice, setNotice] = useState("");
  const editor = useRef<HTMLTextAreaElement>(null);
  const revision = useRef(0);

  function edit(next: string) {
    revision.current++;
    setHits(undefined);
    setAck(false);
    if (next.length > INPUT_LIMIT) {
      setNotice("That edit exceeds the limit. Nothing was added. Try a smaller excerpt.");
      return;
    }
    setText(next);
    setNotice("");
  }

  useEffect(() => {
    let generation = 0;
    const area = editor.current;
    function clear() {
      if (area) area.value = "";
      edit("");
    }
    function check() {
      const request = ++generation;
      clear();
      setSignedIn(undefined);
      api<Me>("/api/auth/me").then(() => request === generation && setSignedIn(true))
        .catch(() => request === generation && setSignedIn(false));
    }
    function restore(event: PageTransitionEvent) {
      if (event.persisted) check();
    }
    check();
    window.addEventListener("pagehide", clear);
    window.addEventListener("pageshow", restore);
    window.addEventListener("aegis:auth-changed", check);
    return () => {
      generation++;
      clear();
      window.removeEventListener("pagehide", clear);
      window.removeEventListener("pageshow", restore);
      window.removeEventListener("aegis:auth-changed", check);
    };
  }, []);

  function inspect() {
    const result = review(text);
    setAck(false);
    setHits("findings" in result ? result.findings : undefined);
    setNotice("error" in result ? result.error : "");
  }

  async function copy() {
    if (!hits || (hits.length && !ack)) return;
    const pending = revision.current;
    try {
      await navigator.clipboard.writeText(text);
      if (pending === revision.current) setNotice("Copied to the system clipboard.");
    } catch {
      if (pending === revision.current) setNotice("Could not copy. Your draft is still here.");
    }
  }

  return <div className="mx-auto max-w-3xl space-y-5 px-4 py-10 text-slate-900">
    <Link href="/dashboard" className="text-sm text-brand-700">← Dashboard</Link>
    <h1 className="text-3xl font-bold">AI Guard</h1>
    <p>Review a prompt before sharing it. Checks run on this device. Aegis does not save or send your draft.</p>
    <p className="rounded-xl bg-amber-50 p-4 text-sm text-amber-950">
      Review for missed details before sharing. Checks look for passwords and other labelled
      secrets, common key formats, email addresses, UPI IDs, and numbers that look like a phone, card,
      Aadhaar or PAN. They miss names and home addresses, and can miss anything written in an unusual way. Redaction cannot prevent prompt injection.
      Extensions and keyboards may see your text.
    </p>
    {signedIn === false && <Link href="/login" className="text-brand-700">Sign in to review text</Link>}
    {signedIn === undefined && <p role="status">Checking session…</p>}
    <section hidden={!signedIn} className="space-y-4">
      <label htmlFor="draft" className="block font-semibold">Prompt draft</label>
      <textarea id="draft" ref={editor} value={text} rows={9} disabled={!signedIn}
        className="w-full rounded-xl border border-slate-300 p-4 focus:ring-2 focus:ring-brand-500"
        spellCheck={false} autoComplete="off" autoCorrect="off" autoCapitalize="off"
        aria-describedby="limit" onChange={e => edit(e.currentTarget.value)} />
      <p id="limit" className="text-sm text-slate-600">{text.length} / 16,384 UTF-16 units · Leaving clears your draft.</p>
      <div className="flex gap-3">
        <button className={primary} onClick={inspect}>Review</button>
        <button className={button} onClick={() => edit("")}>Clear</button>
      </div>
      <p role="status">{notice}</p>
      {hits && <>
        <h2 aria-live="polite" className="font-semibold">{hits.length ? "Matches found · " + hits.length : "No matching patterns found."}</h2>
        <ul className="divide-y divide-slate-200">
          {hits.map(({start, end, category, line}, i) => <li key={start} className="flex flex-wrap items-center justify-between gap-2 py-2">
            <button className="text-left text-brand-700 underline" onClick={() => {
              editor.current?.focus();
              editor.current?.setSelectionRange(start, end);
            }}>{i+1}. {category} · line {line}</button>
            <button className={button} aria-label={"Redact match " + (i+1)} onClick={() => {
              const marker = text.length - (end - start) + 10 <= INPUT_LIMIT ? "[REDACTED]" : "█";
              edit(text.slice(0,start) + marker + text.slice(end));
              editor.current?.focus();
            }}>Redact</button>
          </li>)}
        </ul>
        {hits.length > 0 && <label className="flex items-center gap-2">
          <input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} />
          I reviewed the remaining matches and want to copy them.
        </label>}
        <p className="text-sm">Other software may read your clipboard. Clear does not erase clipboard history.</p>
        <button className={primary} disabled={hits.length > 0 && !ack} onClick={copy}>Copy reviewed text</button>
      </>}
    </section>
  </div>;
}
