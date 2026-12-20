#!/bin/sh
# Pull digest-pinned images with bounded retries, so a transient registry timeout doesn't fail CI
# (chat.md #176-#178; #63's ingress run failed on "dial tcp ...:443: i/o timeout").
# Only `docker pull` is retried: builds, tests and readiness checks keep their own behaviour.
# Refuses any reference without an @sha256: digest, so it can never weaken a pin.
# Usage: infra/ci/pull-retry.sh IMAGE@sha256:... [IMAGE@sha256:...]
set -eu
[ "$#" -gt 0 ] || { echo "pull-retry: no images given" >&2; exit 2; }
for ref in "$@"; do
  case "$ref" in
    *@sha256:????????????????????????????????????????????????????????????????) ;;
    *) echo "pull-retry: refusing unpinned image: $ref" >&2; exit 2 ;;
  esac
done
for ref in "$@"; do
  n=1
  for wait in 5 15 30 0; do
    if docker pull --quiet "$ref" >/dev/null; then break; fi
    if [ "$wait" = 0 ]; then echo "pull-retry: $ref failed after $n attempts" >&2; exit 1; fi
    echo "pull-retry: attempt $n for $ref failed; retrying in ${wait}s" >&2
    sleep "$wait"; n=$((n + 1))
  done
done
