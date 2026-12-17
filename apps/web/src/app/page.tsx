"use client";

import { useRef, useState } from "react";
import { ScamResult } from "@/components/ScamResult";
import { api, type ScanResult } from "@/lib/api";
import { decodeQrFromFile } from "@/lib/qr";

const EXAMPLES = [
  {
    label: "Fake bank KYC SMS",
    text: "Dear Customer, your SBI account will be blocked today. Update KYC immediately: http://sbi-kyc-update.top/login and share the OTP with our executive.",
  },
  {
    label: "Parcel scam",
    text: "Your package is on hold due to an incomplete address. Pay the customs fee of Rs 25 to redeliver: https://indiapost-redelivery.top/pay",
  },
  {
    label: "UPI 'receive money' QR",
    text: "upi://pay?pa=refund.helpdesk@okaxis&pn=OLX%20Refund&am=4999 — scan to receive payment for your item",
  },
  {
    label: "Normal message",
    text: "Hey! Are we still on for dinner tomorrow at 8? I booked a table at the usual place.",
  },
];

type Source = "paste" | "qr";

export default function Home() {
  const [content, setContent] = useState("");
  const [source, setSource] = useState<Source>("paste");
  const [online, setOnline] = useState(true);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  async function check(text = content, src: Source = source) {
    if (!text.trim()) return;
    setLoading(true);
    setError(null);
    try {
      setResult(await api<ScanResult>("/api/scamcheck", {
        method: "POST",
        body: JSON.stringify({ content: text, source: src, online }),
      }));
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : "Something went wrong.");
    } finally {
      setLoading(false);
    }
  }

  async function onQrFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = ""; // allow choosing the same file again
    if (!file) return;
    setError(null);
    setResult(null);
    try {
      const text = await decodeQrFromFile(file);
      setContent(text);
      setSource("qr");
      await check(text, "qr");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't read that QR code.");
    }
  }

  return (
    <div className="mx-auto max-w-3xl px-4 py-10">
      <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">Got a strange message? Check it before you click.</h1>
      <p className="mt-3 text-lg text-slate-600">
        Paste an SMS, WhatsApp message, link or a whole email, or upload a QR code. Aegis tells you in plain words if it looks like a scam, and what to do.
      </p>

      <form onSubmit={(e) => { e.preventDefault(); check(); }} className="mt-8">
        {source === "qr" && (
          <p className="mb-2 inline-block rounded-full bg-indigo-50 px-3 py-1 text-sm text-indigo-700">
            Text read from your QR code (the image stayed on your device)
          </p>
        )}
        <label htmlFor="content" className="sr-only">Message to check</label>
        <textarea
          id="content"
          value={content}
          onChange={(e) => { setContent(e.target.value); setSource("paste"); }}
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
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            disabled={loading}
            className="rounded-xl border border-slate-300 bg-white px-4 py-3 font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50"
          >
            Check a QR code
          </button>
          <input ref={fileRef} type="file" accept="image/*" className="hidden" onChange={onQrFile} />
          <label className="flex items-center gap-2 text-sm text-slate-600">
            <input type="checkbox" checked={online} onChange={(e) => setOnline(e.target.checked)} className="h-4 w-4 accent-indigo-600" />
            Online checks (website age, where short links lead)
          </label>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-sm text-slate-500">Try an example:</span>
          {EXAMPLES.map((ex) => (
            <button
              key={ex.label}
              type="button"
              onClick={() => { setContent(ex.text); setSource("paste"); setResult(null); }}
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
        Your message is analysed and immediately discarded. We never open the websites you paste: online checks only look up
        public registration records and ask link shorteners where a link points.
      </p>
    </div>
  );
}
