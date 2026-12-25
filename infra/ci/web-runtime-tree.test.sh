#!/bin/sh
# Tests for web-runtime-tree.sh with a stand-in docker, plus the walker's fixture tests.
# Usage: sh infra/ci/web-runtime-tree.test.sh   (exit 0 = all passed)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
node "$HERE/web-runtime-tree.test.js" || exit 1
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
cat > "$T/lock.json" <<'L'
{"lockfileVersion":3,"packages":{"":{"name":"web"},"node_modules/next":{"version":"1.0.0"},"node_modules/devtool":{"version":"1.0.0","dev":true}}}
L
# Stand-in docker: the runtime image prints $T/walk_out and exits $T/walk_rc; the build image
# prints $T/npm_out and exits $T/npm_rc. The image is the first argument after the -v options.
cat > "$T/docker" <<STUB
#!/bin/sh
for a in "\$@"; do case "\$a" in
  rt)  cat "$T/walk_out"; exit \$(cat "$T/walk_rc") ;;
  bld) cat "$T/npm_out"; exit \$(cat "$T/npm_rc") ;;
esac; done
exit 99
STUB
chmod +x "$T/docker"
fails=0
c() {  # label want-rc want-text walk_out walk_rc npm_out npm_rc
  printf '%b' "$4" > "$T/walk_out"; echo "$5" > "$T/walk_rc"; printf '%b' "$6" > "$T/npm_out"; echo "$7" > "$T/npm_rc"
  out=$(PATH="$T:$PATH" sh "$HERE/web-runtime-tree.sh" rt bld "$T/lock.json" 2>&1); got=$?
  case "$out" in *"$3"*) ok=1 ;; *) ok=0 ;; esac
  if [ "$got" != "$2" ] || [ $ok = 0 ]; then echo "FAIL: $1 rc=$got (want $2) out=[$out]"; fails=$((fails+1)); fi
}
P='/app\n/app/node_modules/next\n'
c "clean"                         0 "1 production paths, all allowed"    "clean\n" 0 "$P" 0
c "walk findings, npm clean"      1 "extra installed package root: x"    "extra installed package root: x\n" 1 "$P" 0
c "npm error keeps walk diagnostics" 1 "extra installed package root: x"  "extra installed package root: x\n" 1 "" 1
c "npm error alone fails"         1 "npm ls failed"                      "clean\n" 0 "" 1
c "empty npm output"              1 "no package paths"                   "clean\n" 0 "" 0
c "only /app in npm output"       1 "no package paths"                   "clean\n" 0 "/app\n" 0
c "dev key in npm output"         1 "not an allowed lockfile key: node_modules/devtool" "clean\n" 0 "$P/app/node_modules/devtool\n" 0
c "unknown key in npm output"     1 "not an allowed lockfile key: node_modules/zzz" "clean\n" 0 "$P/app/node_modules/zzz\n" 0
c "/app prefix lookalike"         1 "unexpected path: /apples"           "clean\n" 0 "$P/apples\n" 0
c "path outside /app"             1 "unexpected path: /usr/lib/x"        "clean\n" 0 "$P/usr/lib/x\n" 0
c "walk incomplete"               2 "incomplete enumeration"             "incomplete enumeration: x\n" 2 "$P" 0
out=$(sh "$HERE/web-runtime-tree.sh" a b 2>&1); [ $? = 2 ] || { echo "FAIL: usage"; fails=$((fails+1)); }
out=$(sh "$HERE/web-runtime-tree.sh" a b "$T/nope.json" 2>&1); [ $? = 2 ] || { echo "FAIL: missing lockfile"; fails=$((fails+1)); }
[ $fails = 0 ] && echo "web-runtime-tree.sh: all wrapper tests passed" || exit 1
