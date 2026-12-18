import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { connection } from "next/server";
import { Nav } from "@/components/Nav";
import "./globals.css";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: "Aegis: is this a scam?",
  description: "Check suspicious messages, links and emails in seconds. Protect your family's digital life.",
};

export default async function RootLayout({ children }: LayoutProps<"/">) {
  // Render per request so Next.js can stamp every script with this request's CSP nonce.
  await connection();
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}>
      <body className="min-h-full flex flex-col bg-slate-50 text-slate-900">
        <Nav />
        <main className="flex-1">{children}</main>
        <footer className="print:hidden border-t border-slate-200 py-6 text-center text-sm text-slate-500">
          Aegis never stores the messages you check. Lost money to a scam in India? Call <b>1930</b> or visit cybercrime.gov.in.
        </footer>
      </body>
    </html>
  );
}
