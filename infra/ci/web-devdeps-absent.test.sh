#!/bin/sh
# Tests for web-devdeps-absent.sh with a stand-in docker (no images needed).
# Usage: sh infra/ci/web-devdeps-absent.test.sh   (exit 0 = all passed)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
# Stand-in: "docker run --rm IMAGE ...". rt -> prints $T/present, exits $T/rt_rc.
# bld -> prints $T/tree, exits $T/bld_rc. Calls to bld are counted in $T/bld_calls.
cat > "$T/docker" <<STUB
#!/bin/sh
case "\$3" in
  rt)  cat "$T/present"; exit \$(cat "$T/rt_rc") ;;
  bld) echo x >> "$T/bld_calls"; cat "$T/tree"; exit \$(cat "$T/bld_rc") ;;
  *)   exit 99 ;;
esac
STUB
chmod +x "$T/docker"
fails=0
case_() {  # name want-exit want-text present tree rt_rc bld_rc
  printf '%b' "$4" > "$T/present"; printf '%b' "$5" > "$T/tree"; echo "$6" > "$T/rt_rc"; echo "$7" > "$T/bld_rc"
  rm -f "$T/bld_calls"
  out=$(PATH="$T:$PATH" sh "$HERE/web-devdeps-absent.sh" rt bld 2>/dev/null); got=$?
  case "$out" in *"$3"*) ok=1 ;; *) ok=0 ;; esac
  if [ "$got" != "$2" ] || [ $ok = 0 ]; then echo "FAIL: $1 exit=$got (want $2) out=[$out]"; fails=$((fails+1)); fi
}
case_ "none present"            0 "absent from the image" ""                       ""                                        0 0
case_ "one present, not prod"   1 "dev package shipped: tailwindcss" "tailwindcss\n" "/app\n/app/node_modules/next\n"      0 0
case_ "scoped present"          1 "dev package shipped: @types/node" "@types/node\n" "/app\n"                             0 0
case_ "prod at top level"       0 "allowed: react" "react\n"             "/app\n/app/node_modules/react\n"         0 0
case_ "same name nested only"   1 "dev package shipped: debug" "debug\n" "/app\n/app/node_modules/x/node_modules/debug\n" 0 0
case_ "prefix is not a match"   1 "dev package shipped: eslint" "eslint\n" "/app\n/app/node_modules/eslint-scope\n"   0 0
case_ "mixed allowed and not"   1 "dev package shipped: vitest" "react\nvitest\n" "/app\n/app/node_modules/react\n"    0 0
case_ "npm ls fails"            1 "npm ls failed" "tailwindcss\n"        "/app/node_modules/tailwindcss\n"         0 1
case_ "runtime read fails"      1 ""            ""                       ""                                        3 0
# usage errors
out=$(sh "$HERE/web-devdeps-absent.sh" rt 2>/dev/null); [ $? = 2 ] || { echo "FAIL: one arg"; fails=$((fails+1)); }
# npm is not called when nothing is present
case_ "no npm call when clean" 0 "absent" "" "" 0 0
[ -e "$T/bld_calls" ] && { echo "FAIL: build stage called when clean"; fails=$((fails+1)); }
[ $fails = 0 ] && echo "web-devdeps-absent: all tests passed" || exit 1
