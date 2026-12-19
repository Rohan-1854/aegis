# Code Guard (in progress, draft)

Code Guard will give a security check-up for a public GitHub repository that you have proved you
control. **Status:** only the scanner part is built, in a draft pull request. The API, the web
page and the design doc come next, and nothing ships until both reviewers agree.

## How it will work

1. **Prove the repository is yours.** Aegis gives you a code. You commit it to
   `.well-known/aegis-verify.txt` on your default branch. Aegis remembers the repository's
   permanent GitHub ID, so renaming the repository or creating a new one with the same name
   doesn't carry the proof over.
2. **Each check proves ownership again**, against one exact commit. Aegis then reads only that
   commit's files.
3. **The files are read in a separate, locked-down process** that has a time limit and size
   limits. If it runs out of time or hits a limit, you get "couldn't finish": no grade, and no
   partial results counted for or against you.
4. **Leaked secrets are reported by kind, file and line only.** Aegis never stores or shows any
   part of the secret.
5. **Your dependency list is only sent to OSV.dev** (a public vulnerability database) if you turn
   that on.

No repository code is ever run, and nothing is written to disk.

## What it checks

- **Leaked secrets:** cloud and API keys, tokens, private keys, database passwords.
- **Vulnerable dependencies:** only if you opt in to OSV.dev.
- **GitHub Actions risks:** script injection, `pull_request_target` misuse, actions not pinned to
  a commit, overly broad token permissions, self-hosted runners.
- **Housekeeping:** committed `.env` files, a SECURITY.md, automatic dependency updates.

## What the scanner answers, and what the app does

The app talks to the scanner through `backend/app/modules/codeguard/scanner_client.py`. It sends only a fingerprint (SHA-256) of the ownership code, never the code itself. Each answer means one thing:

| Scanner answer | Meaning | What the app does |
|---|---|---|
| 200 | Result (or ownership confirmed) | Checks the answer's shape; anything unexpected counts as "unavailable" |
| 403 | Proof gone, or the repository or its owner changed | Mark the repository lost; hide findings; send the generic loss alert |
| 429 | Busy: one scan at a time, or the shared GitHub limit is used up | Say "try later"; change nothing |
| 503 | GitHub or the network is down | Mark unavailable and hide findings until ownership is proved again |
| 422 | Not a usable public GitHub repository | Show the fixed error |

GitHub's request limit applies to the server's IP address, so it's shared by every user. That is why hitting it counts as "busy" (429), not as an outage that would hide someone's reports.

- Scanner requests to GitHub are capped at 50 an hour, and the cap is counted before each request is sent. It is held in memory per running scanner, so run one scanner.
- When GitHub reports 10 or fewer requests left, or answers 403/429, the scanner waits for the time GitHub gives, or a full hour if GitHub gives none. It never retries in a loop.
- Opening a report never calls the scanner. A report is shown only if ownership was proved within the last 8 days and the repository isn't marked unavailable.
