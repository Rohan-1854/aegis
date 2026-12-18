# Code Guard

A security check-up for a GitHub repository. Type `owner/repository` (or paste the GitHub link)
and you get a grade from A to F with a fix for every problem.

**What it looks for:**
- **Leaked secrets:** passwords, API keys, tokens and private keys committed to the code. They're
  shown partly hidden. If one is found, revoke or rotate it with the provider. Deleting it from the
  code isn't enough, because it stays in the git history.
- **Vulnerable dependencies:** packages in your lockfiles (npm, Python, Go, Rust) with known
  security problems, and the version to upgrade to.
- **Unsafe GitHub Actions:** workflows that let strangers run commands with your secrets,
  actions not pinned to a fixed version, and tokens with more permission than needed.
- **Housekeeping:** committed `.env` files, a missing SECURITY.md, and automatic dependency
  updates that aren't turned on.

**Good to know:** it checks public repositories only (for now), reads the default branch, never
runs the code, and rechecks every week, alerting you if something new and serious appears.
