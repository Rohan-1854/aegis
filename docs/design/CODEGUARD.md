# Code Guard (Phase 5)

A security check-up for a GitHub repository, written for people who aren't security experts.

## How it works

1. The API passes `owner/name` to the isolated **scanner worker**, which reads repository
   metadata from `api.github.com` (refusing private repositories and anything over 2 GB) and
   downloads one tarball of the default branch from `codeload.github.com`. All network access
   goes through netguard.
2. The tarball is **read as a stream in memory**. Nothing is extracted to disk, so paths can't
   escape and symlinks are ignored. There are caps: 60 MB download, 300 MB read, 40,000 files,
   1 MB per file. `node_modules`, `vendor` and build folders are skipped, and binaries are
   detected and skipped. **No repository code is executed.**
3. The checks run (below), the report is returned and stored, and new high-risk problems raise
   an alert. Repositories are rechecked weekly by the alerts worker.

Set `AEGIS_GITHUB_TOKEN` on the scanner (a read-only token) to raise GitHub's limit from
60 to 5,000 requests an hour.

## Checks

| Category | What |
|---|---|
| Leaked secrets | AWS, GitHub, Slack, Stripe live, Google, OpenAI, Anthropic and Telegram tokens; private keys; database URLs with passwords; plus secret-named variables holding high-entropy strings (placeholders and env lookups are ignored). Matches in test/example folders are downgraded. **Reports show only the first 4 characters.** |
| Vulnerable dependencies | Lockfiles: `package-lock.json` (v1–v3), pinned `requirements*.txt`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.mod`. Queried against **OSV.dev** in batches of 500; up to 150 advisories are fetched for severity and fixed versions. If OSV is down, this is reported as "couldn't check", not as a pass. |
| GitHub Actions | Script injection (attacker-controlled `${{ github.event.* }}` inside `run:`); `pull_request_target` that checks out PR code; third-party actions not pinned to a commit SHA; `write-all` or missing `permissions:`; self-hosted runners in public repos. |
| Housekeeping | Committed `.env` files, SECURITY.md, Dependabot/Renovate. |

Scoring and grades are the same as Site Scan.

## Ethics and limits

- **Public repositories only.** Their contents are already public, and reports partly hide any
  secrets. Private repositories will need a GitHub App with read-only, per-repo access (later).
- **Only the latest snapshot is read.** A secret deleted in a later commit is still in git
  history. Every secret finding tells the user to revoke the secret, not just delete it.
- Pattern-based checks can miss things or flag harmless ones. Reports explain what was matched.
