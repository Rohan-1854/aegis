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
