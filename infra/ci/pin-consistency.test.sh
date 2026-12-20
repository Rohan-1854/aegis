#!/bin/sh
# Tests for pin-consistency.sh on small fixture files. Usage: sh infra/ci/pin-consistency.test.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
A="$(printf 'a%.0s' $(seq 64))"; B="$(printf 'b%.0s' $(seq 64))"; C="$(printf 'c%.0s' $(seq 64))"
fails=0
check() {  # $1 = expected exit, $2 = label; fixtures already written to $T/wf $T/ship1 $T/ship2
  sh "$HERE/pin-consistency.sh" "$T/wf" -- "$T/ship1" "$T/ship2" >/dev/null 2>&1; got=$?
  [ "$got" = "$1" ] || { echo "FAIL: $2 (exit $got, want $1)"; fails=$((fails+1)); }
}
ship() { printf '    image: redis:7-alpine@sha256:%s\n    image: postgres:17-alpine@sha256:%s\n' "$1" "$2" > "$T/ship1"
         printf 'FROM postgres:17-alpine@sha256:%s AS x\n' "$3" > "$T/ship2"; }
wf() { printf '%s\n' "$@" > "$T/wf"; }

ship "$A" "$B" "$B"
wf "  image: redis:7-alpine@sha256:$A" "        image: postgres@sha256:$B  # tag dropped"
check 0 "matching pins, tagless workflow ref"
wf "  container: semgrep/semgrep@sha256:$C"
check 0 "CI-only image is allowed"
wf "  run: docker run docker.io/library/redis:7-alpine@sha256:$A"
check 0 "docker.io/library/ prefix normalised"
wf "  image: redis:7-alpine@sha256:$A" "  run: docker run redis:7-alpine@sha256:$A"
ship "$C" "$B" "$B"
check 1 "PR #25 replay: Compose moved, workflow not"
ship "$A" "$B" "$C"
wf "  image: redis:7-alpine@sha256:$A"
check 1 "shipped files disagree (two postgres digests)"
ship "$A" "$B" "$B"
wf "  image: redis:7-alpine@sha256:$A" "  image: redis:7-alpine@sha256:$C"
check 1 "one of several workflow pins drifts"
wf "        image: postgres@sha256:$C"
check 1 "tagless workflow ref drifts (normalisation must still match it)"
wf "  image: docker.io/library/redis@sha256:$C"
check 1 "prefixed workflow ref drifts"
wf "  image: redis:8-alpine@sha256:$A"
check 0 "tag differs but digest identical (digest is what runs)"
ship "$A" "$B" "$B"
wf "  run: docker run --rm redis:7-alpine sh"
check 1 "unpinned shipped image in a workflow docker run"
wf "  container: semgrep/semgrep:latest"
check 1 "unpinned CI-only container"
wf "      postgres:" "        image: postgres"
check 1 "unpinned service image (no tag, no digest)"
wf "  image: redis:7-alpine@sha256:$A"
printf '    image: redis:7-alpine\n' > "$T/ship1"
check 1 "unpinned image in shipped Compose"
ship "$A" "$B" "$B"; printf 'FROM node:24-alpine\n' > "$T/ship2"
check 1 "unpinned FROM in a shipped Dockerfile"
ship "$A" "$B" "$B"
wf "  env: { REDIS_PASSWORD: x }" "  run: redis-cli ping" "  image: redis:7-alpine@sha256:$A"
check 0 "plain mentions of redis are not image references"
wf "  run: psql -c 'SELECT 1' <<SQL" "                  FROM pg_roles AS r" "  image: redis:7-alpine@sha256:$A"
check 0 "SQL FROM in the workflow is not a Dockerfile FROM"
printf 'no pins here\n' > "$T/ship1"; printf 'FROM scratch\n' > "$T/ship2"
check 2 "no pinned images in shipped files"
sh "$HERE/pin-consistency.sh" "$T/wf" >/dev/null 2>&1; [ $? = 2 ] || { echo "FAIL: usage error"; fails=$((fails+1)); }
sh "$HERE/pin-consistency.sh" "$T/missing" -- "$T/ship1" >/dev/null 2>&1; [ $? = 2 ] || { echo "FAIL: unreadable file"; fails=$((fails+1)); }
[ "$fails" = 0 ] && echo "pin-consistency tests: all passed" || { echo "pin-consistency tests: $fails failed"; exit 1; }
