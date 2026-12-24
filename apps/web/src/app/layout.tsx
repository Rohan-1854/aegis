import type { Metadata } from "next";
import { Archivo, Geist_Mono } from "next/font/google";
import { connection } from "next/server";
import { Nav } from "@/components/Nav";
import "./globals.css";

const archivo = Archivo({ variable: "--font-archivo", subsets: ["latin"], axes: ["wdth"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: "Aegis: is this a scam?",
  description: "Check suspicious messages, links and emails in seconds. Protect your family's digital life.",
};

export default async function RootLayout({ children }: LayoutProps<"/">) {
  // Render per request so Next.js can stamp every script with this request's CSP nonce.
  await connection();
  return (
    <html lang="en" className={`${archivo.variable} ${geistMono.variable} h-full antialiased`}>
      <body className="min-h-full flex flex-col bg-paper text-ink">
        <Nav />
        <main className="flex-1">{children}</main>
        <footer className="relative z-[3] bg-ink px-4 py-8 text-center text-white print:hidden">
          Aegis never stores the messages you check. Lost money to a scam in India? Call <b>1930</b> or visit cybercrime.gov.in.
        </footer>
      </body>
    </html>
  );
}
