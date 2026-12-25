# Scam Check

Paste a message, link or full email, or upload a QR code image. Aegis explains, in plain words,
which red flags it found (urgency, fake brands, look-alike domains, payment requests, UPI "collect"
QR codes and more) and gives a verdict: **likely scam**, **suspicious** or **no red flags**.

- Looks for the scams reported most in India: fake power cuts, "digital arrest", "this is my new number", fake e-challans and
  APK files, WhatsApp jobs, guaranteed profits, loan-app and video blackmail, customs gifts, "sent by mistake" and more,
  in English, with common Hindi and Hinglish wording.
- Knows that only banks can own `.bank.in` addresses and only government bodies `.gov.in`, so the real ones are not called fake.
- Works without an account. Nothing you paste is stored.
- Optional online checks (domain age, where a short link really goes, Google Safe Browsing) run in a
  separate, locked-down scanner that can only reach public websites.
- The 3D film on the home page shows made-up sample messages only. It is told the verdict, never your text
  (`apps/web/src/components/film/engine.d.ts`).

## How good is it?

It is a first check, not a guarantee. On 25 December 2026 we wrote three sets of messages the rules had not been written for:

| Set | Scams flagged | Ordinary messages left alone |
|---|---|---|
| 1 | 7 of 16 | 16 of 18 |
| 2, after fixing what set 1 showed | 8 of 16 | 18 of 19 |
| 3, after fixing what set 2 showed | 10 of 16 | 18 of 19 |

What set 3 showed was then fixed too, and all these messages are now tests (`backend/tests/scam_messages.py`), so passing them is
no longer a measure of new ones. The sets are small and we wrote them ourselves; real messages may score differently. Expect it to
miss some scams, above all friendly chats that ask for money only later. That is why a clean result never says "safe".

Sources for the scam types and official addresses: [RBI on .bank.in](https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=12837),
[Sanchar Saathi on fake challans](https://sancharsaathi.gov.in/SancharSaathiDocuments/FakeTrafficChallan/FakeTrafficChallan.pdf) and
[investment scams](https://sancharsaathi.gov.in/SancharSaathiDocuments/KeepYourselfAwareDocuments/InvestmentScam.pdf),
[Department of Financial Services](https://financialservices.gov.in/beta/page/csft).
