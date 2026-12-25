import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = { title: "Page not found · Aegis" };

export default function NotFound() {
  return (
    <div className="mx-auto max-w-xl px-4 py-16">
      <h1 className="text-3xl font-bold">This page doesn&apos;t exist</h1>
      <p className="mt-3 text-lg text-slate-600">The link may be old or mistyped. If someone sent it to you in a message you weren&apos;t expecting, check that message first.</p>
      <Link href="/#check" className="mt-6 inline-flex min-h-11 items-center bg-brand-600 px-5 font-semibold text-white hover:bg-brand-500">Check a message</Link>
    </div>
  );
}
