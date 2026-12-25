#!/usr/bin/env bash
# Run the web end-to-end tests (apps/web/src/lib/crypto/*.e2e.test.ts) against a real API and the
# built web app, so they stop being skipped in CI (chat.md #162). Everything is throwaway: a fresh
# SQLite database and storage directory in a temp folder, and two test users with 2-hour sessions.
# These tests use Node fetch through the Next.js /api proxy, like the browser would. browser.mjs then
# walks through sign-up, passkeys, the Vault and account recovery in real Chrome.
#
# Needs: backend Python deps installed; `npm ci` and `npm run build` done in apps/web; Chrome.
# Usage (from the repo root): bash infra/e2e/ci.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
API_PID=""; WEB_PID=""
cleanup() {
  # Cleanup must never change the result: wait for both servers to exit (so the database file is
  # closed, which Windows requires before deletion), then remove the temp folder best-effort.
  set +e
  [ -n "$WEB_PID" ] && kill "$WEB_PID" 2>/dev/null && wait "$WEB_PID" 2>/dev/null
  [ -n "$API_PID" ] && kill "$API_PID" 2>/dev/null && wait "$API_PID" 2>/dev/null
  rm -rf "$WORK" 2>/dev/null
  return 0
}
trap cleanup EXIT

PY="${PYTHON:-python}"
export AEGIS_ENV=development
# Paths handed to Python must be native ones (Git Bash on Windows: C:/...; Linux: unchanged).
NATIVE="$WORK"; command -v cygpath >/dev/null && NATIVE="$(cygpath -m "$WORK")"
export AEGIS_DATABASE_URL="sqlite:///$NATIVE/e2e.db"
export AEGIS_STORAGE_DIR="$NATIVE/storage"
export AEGIS_OUTBOX_DIR="$NATIVE/outbox"
mkdir -p "$AEGIS_STORAGE_DIR"
# The browser journey signs in far more often than a person would. The limits have their own tests.
export AEGIS_RATE_LIMIT_AUTH=200

(cd "$ROOT/backend" && exec "$PY" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 >"$WORK/api.log" 2>&1) &
API_PID=$!
(cd "$ROOT/apps/web" && AEGIS_API_URL=http://127.0.0.1:8000 exec node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3000 >"$WORK/web.log" 2>&1) &
WEB_PID=$!

ready() { curl -fsS --max-time 5 -o /dev/null "$1"; }
for _ in $(seq 1 60); do
  if ready http://127.0.0.1:8000/api/health && ready http://127.0.0.1:3000/login; then break; fi
  sleep 1
done
if ! ready http://127.0.0.1:8000/api/health || ! ready http://127.0.0.1:3000/login; then
  # This repository's CI logs are public: no raw server output, only which server failed.
  ready http://127.0.0.1:8000/api/health || echo "API did not answer /api/health" >&2
  ready http://127.0.0.1:3000/login || echo "web app did not answer /login" >&2
  echo "API or web app did not start (run infra/e2e/ci.sh locally to see server logs)" >&2; exit 1
fi

# localhost (not 127.0.0.1): it must match the API's allowed origin, http://localhost:3000.
export E2E_BASE_URL=http://localhost:3000
export E2E_PYTHON="$PY"   # emergency.e2e.test.ts runs backend/scripts/e2e_backdate.py with it

# Each file assumes brand-new users (it sets up their vaults), so every file gets two fresh users
# (owner, plus a second person for the family and emergency tests) and the files run one by one.
status=0
: >"$WORK/vitest.log"
for test in vault family emergency; do
  # Throwaway usernames are not printed (public CI logs).
  (cd "$ROOT/backend" && "$PY" scripts/e2e_session.py "$NATIVE/s1" >/dev/null && "$PY" scripts/e2e_session.py "$NATIVE/s2" >/dev/null)
  E2E_SESSION="$(cat "$WORK/s1")"; export E2E_SESSION
  E2E_SESSION2="$(cat "$WORK/s2")"; export E2E_SESSION2
  (cd "$ROOT/apps/web" && npx vitest run --reporter=verbose "src/lib/crypto/$test.e2e.test.ts") 2>&1 \
    | tee -a "$WORK/vitest.log" || status=1
done

node "$ROOT/infra/e2e/browser.mjs" "$E2E_BASE_URL" || status=1

# Vitest colours its output in CI; the colour codes split test names, so strip them first.
sed 's/\x1b\[[0-9;]*m//g' "$WORK/vitest.log" >"$WORK/vitest.txt"
# Every test must have run and passed, by name. The only allowed skip is the live breach check,
# which calls a third-party API (set E2E_LIVE_BREACH=1 and run the scanner to include it).
for name in "vault end-to-end > setup, unlock, create, update, read back" \
            "family vault end-to-end > create, invite, verify, share, edit together, remove with re-key" \
            "emergency access + breach check end-to-end > invite, verify, request, wait, release read-only"; do
  grep -F "✓" "$WORK/vitest.txt" | grep -qF "$name" || { echo "did not pass: $name" >&2; status=1; }
done
skips="$(grep -F "↓" "$WORK/vitest.txt" | grep -vF "breach check via k-anonymity through the live relay" || true)"
if [ -n "$skips" ]; then echo "unexpected skipped tests:" >&2; echo "$skips" >&2; status=1; fi
# Evidence for green runs too: every API request the tests made, as method, path and status only
# (uvicorn access-log lines; no bodies, cookies or headers are logged there). This repository's CI
# logs are public, so IDs in paths (vaults, items, invites, grants) are replaced with {id} and any
# query string is dropped.
echo "--- API requests made by the e2e tests (method path status; IDs replaced) ---"
sed -nE 's/.*"([A-Z]+) ([^ ?]+)[^ ]* HTTP\/[0-9.]+" ([0-9]{3}).*/\1 \2 \3/p' "$WORK/api.log" \
  | sed -E 's/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/{id}/g; s#/[A-Za-z0-9_-]{20,}#/{id}#g' \
  | sort | uniq -c
# On failure too, only the sanitized summary above is printed: no raw server log tail.
if [ "$status" != 0 ]; then echo "e2e failed; see the test output and request summary above" >&2; fi
exit "$status"
