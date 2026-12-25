#!/bin/sh
# Web image: extra installed package roots and metadata drift (chat.md #207-#209).
# 1) walk the runtime image's node_modules against the checked-out lockfile (web-runtime-tree.js);
# 2) then cross-check: every path from the build stage's `npm ls --omit=dev --all --parseable`,
#    except the exact /app root, must be an allowed lockfile key; empty output or an npm error fails.
# The walk runs first, so an npm failure can't hide its diagnostics.
# Usage: sh infra/ci/web-runtime-tree.sh RUNTIME_IMAGE BUILD_STAGE_IMAGE LOCKFILE
# Exit: 0 clean, 1 findings, 2 cannot enumerate or usage.
set -u
[ $# -eq 3 ] || { echo "usage: $0 RUNTIME_IMAGE BUILD_STAGE_IMAGE LOCKFILE" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
lock="$(cd "$(dirname "$3")" && pwd)/$(basename "$3")"
[ -f "$lock" ] || { echo "no lockfile at $3" >&2; exit 2; }

docker run --rm -v "$here/web-runtime-tree.js:/check/tree.js:ro" -v "$lock:/check/lock.json:ro" \
  "$1" node /check/tree.js walk /app /check/lock.json
walk_rc=$?

npm_rc=0
if ! allowed=$(node "$here/web-runtime-tree.js" allowed "$lock"); then
  echo "npm cross-check: cannot read allowed keys from the lockfile"; npm_rc=2
elif ! out=$(docker run --rm "$2" npm ls --omit=dev --all --parseable); then
  echo "npm cross-check: npm ls failed"; npm_rc=1
else
  n=0
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    [ "$p" = "/app" ] && continue
    n=$((n+1))
    case "$p" in
      /app/node_modules/*)
        k=${p#/app/}
        printf '%s\n' "$allowed" | grep -qxF "$k" || { echo "npm cross-check: not an allowed lockfile key: $k"; npm_rc=1; } ;;
      *) echo "npm cross-check: unexpected path: $p"; npm_rc=1 ;;
    esac
  done <<OUT
$out
OUT
  if [ "$n" -eq 0 ]; then echo "npm cross-check: no package paths in npm ls output"; npm_rc=1
  elif [ "$npm_rc" -eq 0 ]; then echo "npm cross-check: $n production paths, all allowed lockfile keys"; fi
fi

[ "$walk_rc" -eq 2 ] || [ "$npm_rc" -eq 2 ] && exit 2
[ "$walk_rc" -eq 0 ] && [ "$npm_rc" -eq 0 ] && exit 0
exit 1
