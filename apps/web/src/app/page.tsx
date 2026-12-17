"use client";

import { useState } from "react";
import { ScamResult } from "@/components/ScamResult";
import { api, type ScanResult } from "@/lib/api";

const EXAMPLES = [
  {
    label: "Fake bank KYC SMS",
    text: "Dear Customer, your SBI account will be blocked today. Update KYC immediately: http://sbi-kyc-update.top/login and share the OTP with our executive.",
  },
  {
    label: "Parcel scam",
    text: "Your package is on hold due to an incomplete address. Pay the customs fee of Rs 25 to redeliver: https://bit.ly/3xYzAbc",
  },
  {
    label: "Normal message",
    text: "Hey! Are we still on for dinner tomorrow at 8? I booked a table at the usual place.",
  },
];

export default function Home() {
  const [content, setContent] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function check(e?: React.FormEvent) {
    e?.preventDefault();
    if (!content.trim()) return;
    setLoading(true);
    setError(null);
    try {
      setResult(await api<ScanResult>("/api/scamcheck", { method: "POST", body: JSON.stringify({ content }) }));
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : "Something went wrong.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="mx-auto max-w-3xl px-4 py-10">
      <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">Got a strange message? Check it before you click.</h1>
      <p className="mt-3 text-lg text-slate-600">
        Paste an SMS, WhatsApp message, link or a whole email. Aegis tells you in plain words if it looks like a scam, and what to do.
      </p>

      <form onSubmit={check} className="mt-8">
        <label htmlFor="content" className="sr-only">Message to check</label>
        <textarea
          id="content"
          value={content}
          onChange={(e) => setContent(e.target.value)}
          rows={7}
          maxLength={100_000}
          placeholder="Paste the message, link or email here…"
          className="w-full rounded-2xl border border-slate-300 bg-white p-4 text-base shadow-sm outline-none focus:border-indigo-500 focus:ring-4 focus:ring-indigo-100"
        />
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button
            type="submit"
            disabled={loading || !content.trim()}
            className="rounded-xl bg-indigo-600 px-6 py-3 font-semibold text-white shadow hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? "Checking…" : "Check it"}
          </button>
          <span className="text-sm text-slate-500">Try an example:</span>
          {EXAMPLES.map((ex) => (
            <button
              key={ex.label}
              type="button"
              onClick={() => { setContent(ex.text); setResult(null); }}
              className="rounded-full border border-slate-300 bg-white px-3 py-1 text-sm text-slate-700 hover:bg-slate-100"
            >
              {ex.label}
            </button>
          ))}
        </div>
      </form>

      {error && <p role="alert" className="mt-6 rounded-xl bg-red-50 p-4 text-red-700">{error}</p>}
      {result && <ScamResult result={result} />}

      <p className="mt-10 text-sm text-slate-500">
        Your message is analysed and immediately discarded. We never open the links you paste.
      </p>
    </div>
  );
}
