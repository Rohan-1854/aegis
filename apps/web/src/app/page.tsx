"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import type { Film, FilmVerdict } from "@/components/film/engine";
import { FILM_COUNT, SAMPLES } from "@/components/film/samples";
import { ScamResult } from "@/components/ScamResult";
import { api, type ScanResult } from "@/lib/api";
import { decodeQrFromFile } from "@/lib/qr";
import "@/components/film/film.css";

const FILM_VERDICT: Record<ScanResult["verdict"], FilmVerdict> = { likely_scam: "bad", suspicious: "warn", no_red_flags: "calm" };

const TOOLS = [
  { href: "#check", name: "Scam Check", text: "Paste a message, link or email and get a plain answer with the reasons.", icon: "M4 5h16v11H9l-5 4z" },
  { href: "/vault", name: "Vault", text: "Passwords and papers, locked on your device before they are saved.", icon: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3" },
  { href: "/sites", name: "Site Scan", text: "Look over your own website for weak spots, with steps to fix them.", icon: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18" },
  { href: "/code", name: "Code Guard", text: "Check your public GitHub repository for leaked secrets and risky settings.", icon: "M9 7l-5 5 5 5M15 7l5 5-5 5" },
];

type Source = "paste" | "qr";

export default function Home() {
  const [content, setContent] = useState("");
  const [source, setSource] = useState<Source>("paste");
  const [online, setOnline] = useState(true);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [sample, setSample] = useState(-1); // which built-in example was last checked, if any
  const [film, setFilm] = useState<Film | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const outRef = useRef<HTMLDivElement>(null);

  // The page is complete without the film, which loads afterwards and only if WebGL works.
  useEffect(() => {
    const stop = new AbortController();
    const family = getComputedStyle(document.body).fontFamily.split(",")[0];
    import("@/components/film/engine")
      .then((m) => m.createFilm(family, stop.signal))
      .then((f) => { if (f && !stop.signal.aborted) setFilm(f); })
      .catch(() => {}); // the static page stays
    return () => stop.abort();
  }, []);

  // The film is told the verdict and which example it was, never the message itself.
  useEffect(() => {
    film?.live(loading ? "check" : result ? "done" : "idle", result ? FILM_VERDICT[result.verdict] : "", sample);
  }, [film, loading, result, sample]);

  // Bring the answer into view when it arrives below the fold (mostly on phones).
  useEffect(() => {
    const out = outRef.current;
    if (result && out && out.getBoundingClientRect().top > window.innerHeight * 0.6) out.scrollIntoView();
  }, [result]);

  async function check(text = content, src: Source = source) {
    if (!text.trim() || loading) return;
    setLoading(true);
    setError(null);
    setResult(null);
    setSample(SAMPLES.findIndex((s) => s.text === text));
    document.getElementById("check")?.scrollIntoView();
    outRef.current?.focus({ preventScroll: true });
    try {
      setResult(await api<ScanResult>("/api/scamcheck", {
        method: "POST",
        body: JSON.stringify({ content: text, source: src, online }),
      }));
    } catch (err) {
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
      document.getElementById("check")?.scrollIntoView();
    }
  }

  function skipFilm(e: React.MouseEvent) {
    e.preventDefault(); // following the link would drop the focus set here
    document.getElementById("check")?.scrollIntoView();
    document.getElementById("content")?.focus({ preventScroll: true });
  }

  const edit = (e: React.ChangeEvent<HTMLTextAreaElement>) => { setContent(e.target.value); setSource("paste"); };
  const submit = (e: React.FormEvent) => { e.preventDefault(); check(); };
  const options = (
    <div className="opts">
      <button type="button" onClick={() => fileRef.current?.click()} disabled={loading}>Check a QR code</button>
      <label>
        <input type="checkbox" checked={online} onChange={(e) => setOnline(e.target.checked)} />
        Online checks (website age, where short links lead)
      </label>
    </div>
  );

  return (
    <div className="signal">
      <input ref={fileRef} type="file" accept="image/*" className="hidden" aria-label="QR code image" onChange={onQrFile} />

      <section id="track">
        <h1>Stop. Check. Then tap.</h1>
        <div className="open" id="open">
          <form id="qf" onSubmit={submit}>
            <label htmlFor="quick">Got a strange message? Check it first.</label>
            <div className="field">
              <textarea id="quick" rows={1} maxLength={100_000} value={content} onChange={edit} placeholder="Paste it here" />
              <button className="btn k" type="submit" disabled={loading || !content.trim()}>Check it</button>
            </div>
            {options}
          </form>
          <div className="acts" id="acts">
            <p>Play the film. Pick a scam:</p>
            {SAMPLES.slice(0, FILM_COUNT).map((s, i) => (
              <button key={s.label} type="button" className="btn" onClick={() => film?.play(i)}>{s.label}</button>
            ))}
          </div>
        </div>
        <div className="sub" id="sub">
          <p>9:41 pm. Your phone lights up.</p>
          <p id="says">{SAMPLES[0].says}</p>
          <p>Your thumb is already moving.</p>
          <p>Ten seconds is all it takes.</p>
          <p>Check. Look at one thing at a time.</p>
          <p>Then tap. This time, to check.</p>
          <p>You were not the only one who got it.</p>
          <p>Warn one person, and it spreads.</p>
        </div>
        <div className="ctl" id="ctl">
          <button id="pp" type="button">Play</button>
          <button id="snd" type="button" aria-pressed="false">Turn sound on</button>
          <div className="ch" id="ch" role="group" aria-label="Chapters" />
          <a href="#check" onClick={skipFilm}>Skip to the checker</a>
        </div>
      </section>

      <section id="check">
        <div className="panel">
          <h2>Now check yours</h2>
          <form onSubmit={submit}>
            {source === "qr" && <p className="note">Text read from your QR code (the image stayed on your device)</p>}
            <label htmlFor="content">Message to check</label>
            <textarea id="content" rows={5} maxLength={100_000} value={content} onChange={edit} placeholder="Paste the message, link or email here…" />
            <button className="btn go" type="submit" disabled={loading || !content.trim()}>{loading ? "Checking…" : "Check it"}</button>
            {options}
            <div className="ex">
              <span>Try an example:</span>
              {SAMPLES.map((s) => (
                <button key={s.label} type="button" disabled={loading} onClick={() => { setContent(s.text); setSource("paste"); check(s.text, "paste"); }}>
                  {s.label}
                </button>
              ))}
            </div>
          </form>
          <div id="out" ref={outRef} role="status" tabIndex={-1}>
            {loading && <p>Reading your message…</p>}
            {error && <p className="err"><b>Couldn&apos;t check it.</b> {error}</p>}
            {result && <ScamResult result={result} />}
          </div>
          <p className="small">
            Your message is analysed and immediately discarded. We never open the websites you paste: online checks only look
            up public registration records and ask link shorteners where a link points.
          </p>
        </div>
      </section>

      <section className="tools" aria-label="Aegis tools">
        {TOOLS.map((t) => (
          <Link key={t.name} href={t.href}>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" aria-hidden="true"><path d={t.icon} /></svg>
            <h2>{t.name}</h2>
            <p>{t.text}</p>
          </Link>
        ))}
      </section>
    </div>
  );
}
