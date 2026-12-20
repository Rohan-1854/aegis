#!/bin/sh
# Tests for pull-retry.sh with a stand-in docker that counts calls (no registry access).
# Usage: sh infra/ci/pull-retry.test.sh   (exit 0 = all passed)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
cp "$HERE/pull-retry.sh" "$T/pr.sh"
export PULL_RETRY_WAITS="0 0 0"
D="$(printf 'a%.0s' $(seq 64))"
fails=0
fake() {  # $1 = number of failures before success (99 = never succeeds)
  printf '#!/bin/sh\nc=$(cat "%s/n" 2>/dev/null || echo 0); c=$((c+1)); echo $c > "%s/n"; [ "$c" -gt %s ]\n' "$T" "$T" "$1" > "$T/docker"
  chmod +x "$T/docker"; rm -f "$T/n"
}
run() {  # $1 want-exit, $2 want-pulls, rest = args
  want=$1; pulls=$2; shift 2
  rm -f "$T/n"
  PATH="$T:$PATH" sh "$T/pr.sh" "$@" 2>/dev/null; got=$?
  n=$(cat "$T/n" 2>/dev/null || echo 0)
  if [ "$got" != "$want" ] || [ "$n" != "$pulls" ]; then
    echo "FAIL: args=[$*] exit=$got (want $want) pulls=$n (want $pulls)"; fails=$((fails+1))
  fi
}
fake 0
run 2 0                                     # no arguments
run 2 0 "redis:7-alpine"                    # no digest
run 2 0 "redis@sha256:abc"                  # short digest
run 2 0 "sample@sha256:$(printf 'z%.0s' $(seq 64))"   # not hex
run 2 0 "redis@sha256:$(printf 'A%.0s' $(seq 64))"    # uppercase hex
run 2 0 "redis@sha256:${D}0"                # 65 digits
run 2 0 "@sha256:$D"                        # empty name
run 2 0 "-redis@sha256:$D"                  # leading dash
run 2 0 "--help@sha256:$D"                  # option-like
run 2 0 "redis@sha256:$D" "bad"             # bad SECOND argument: zero pulls
run 2 0 "redis@sha256:$D
x@sha256:$D"                                # embedded newline
run 0 1 "redis:7-alpine@sha256:$D"          # valid, pulls once
run 0 2 "redis@sha256:$D" "library/nginx:1.30-alpine@sha256:$D"   # two valid
fake 2; run 0 3 "redis@sha256:$D"           # flaky registry: third attempt succeeds
fake 99; run 1 4 "redis@sha256:$D"          # down: fails after exactly 4 attempts
[ "$fails" = 0 ] && echo "pull-retry tests: all passed" || { echo "pull-retry tests: $fails failed"; exit 1; }
