# Scam Check

Paste a message, link or full email, or upload a QR code image. Aegis explains, in plain words,
which red flags it found (urgency, fake brands, look-alike domains, payment requests, UPI "collect"
QR codes and more) and gives a verdict: **likely scam**, **suspicious** or **no red flags**.

- Works without an account. Nothing you paste is stored.
- Optional online checks (domain age, where a short link really goes, Google Safe Browsing) run in a
  separate, locked-down scanner that can only reach public websites.
- The 3D film on the home page shows made-up sample messages only. It is told the verdict, never your text
  (`apps/web/src/components/film/engine.d.ts`).
