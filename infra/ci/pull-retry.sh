#!/bin/sh
# Pull digest-pinned images with bounded retries, so a transient registry timeout doesn't fail CI
# (chat.md #176-#180; #63's ingress run failed on "dial tcp ...:443: i/o timeout").
# Only `docker pull` is retried: builds, tests and readiness checks keep their own behaviour.
# Every reference must be NAME@sha256:<64 lowercase hex> (NAME non-empty, no leading "-", no
# whitespace), checked for ALL arguments before the first pull: one bad reference = zero pulls.
# Usage: infra/ci/pull-retry.sh IMAGE@sha256:... [IMAGE@sha256:...]
# Tests: infra/ci/pull-retry.test.sh
set -eu
ATTEMPTS=4
WAITS="${PULL_RETRY_WAITS:-5 15 30}"   # seconds between attempts; tests set 0 0 0
[ "$#" -gt 0 ] || { echo "pull-retry: no images given" >&2; exit 2; }
nl='
'
for ref in "$@"; do
  case "$ref" in *"$nl"*|*' '*|*'	'*) ok=no ;; *) ok=yes ;; esac
  if [ "$ok" = no ] || ! printf '%s\n' "$ref" | grep -Eqx '[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}'; then
    echo "pull-retry: refusing image reference (need NAME@sha256:<64 lowercase hex>): $ref" >&2
    exit 2
  fi
done
for ref in "$@"; do
  attempt=1
  until docker pull --quiet "$ref" >/dev/null; do
    if [ "$attempt" -ge "$ATTEMPTS" ]; then
      echo "pull-retry: $ref failed after $attempt attempts" >&2; exit 1
    fi
    wait=$(echo $WAITS | cut -d' ' -f"$attempt")
    echo "pull-retry: attempt $attempt for $ref failed; retrying in ${wait:-30}s" >&2
    sleep "${wait:-30}"
    attempt=$((attempt + 1))
  done
done
