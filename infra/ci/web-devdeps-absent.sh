#!/bin/sh
# Fails if any direct devDependency of the web app is installed at the top level of the
# shipped image, unless npm in the build stage places that exact folder in the production tree.
# Scope: direct devDependencies at node_modules/<name> only. Transitive dev-only packages are
# not checked (chat.md #203). The four names in the workflow smoke stay as a separate check.
# Usage: sh infra/ci/web-devdeps-absent.sh RUNTIME_IMAGE BUILD_STAGE_IMAGE
set -eu
[ $# -eq 2 ] || { echo "usage: $0 RUNTIME_IMAGE BUILD_STAGE_IMAGE" >&2; exit 2; }
rt=$1; bld=$2
# Names come from the image's own package.json (copied by apps/web/Dockerfile), read with node.
present=$(docker run --rm "$rt" node -e '
const fs = require("fs");
const dev = Object.keys(require("/app/package.json").devDependencies || {});
if (dev.length === 0) { console.error("no devDependencies listed in /app/package.json"); process.exit(3); }
for (const n of dev) if (fs.existsSync("/app/node_modules/" + n)) console.log(n);
console.error("checked " + dev.length + " direct devDependencies");
') || { echo "could not read devDependencies from $rt" >&2; exit 1; }
if [ -z "$present" ]; then
  echo "direct devDependencies absent from the image"; exit 0
fi
# Something is present: allowed only if the build stage's production tree has that exact folder.
if ! tree=$(docker run --rm "$bld" npm ls --omit=dev --all --parseable); then
  for n in $present; do echo "dev package shipped: $n (npm ls failed, so no exception can be shown)"; done
  exit 1
fi
fail=0
for n in $present; do
  if printf '%s\n' "$tree" | grep -qxF "/app/node_modules/$n"; then
    echo "allowed: $n is in the production tree at /app/node_modules/$n"
  else
    echo "dev package shipped: $n"; fail=1
  fi
done
exit $fail
