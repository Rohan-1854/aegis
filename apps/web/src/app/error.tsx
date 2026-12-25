"use client";

import Link from "next/link";

/** Shown when a page crashes. Never prints the error: it could contain what the person was working on. */
export default function ErrorPage({ reset }: { error: Error; reset: () => void }) {
  return (
    <div role="alert" className="mx-auto max-w-xl px-4 py-16">
      <h1 className="text-3xl font-bold">Something went wrong on this page</h1>
      <p className="mt-3 text-lg text-slate-600">Try again. If it keeps happening, go back to the start. Anything you already saved is still saved.</p>
      <div className="mt-6 flex flex-wrap gap-3">
        <button onClick={reset} className="min-h-11 bg-brand-600 px-5 font-semibold text-white hover:bg-brand-500">Try again</button>
        <Link href="/" className="inline-flex min-h-11 items-center border border-slate-300 bg-white px-5 font-semibold hover:bg-slate-100">Go to the start</Link>
      </div>
    </div>
  );
}
