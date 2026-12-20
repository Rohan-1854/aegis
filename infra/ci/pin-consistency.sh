#!/bin/sh
# Fail if CI tests a different image than ships (chat.md #184). For every digest-pinned image in
# the workflow whose repository also appears in a shipped file (Compose or Dockerfile), the digest
# must be identical. Each shipped repository must also have exactly one digest across all shipped
# files. CI-only images (e.g. semgrep) are allowed. Example of the drift this stops: Dependabot
# PR #25 moved Redis in Compose to 8.12.2 while the limiter tests kept running 7.4.12.
# Unpinned references to images (image:, container:, FROM, or a shipped repo:tag) fail too.
# --expect REPO (repeatable): the workflow must pin REPO at least once, so removing or renaming a
# pin can't make the check pass vacuously; with no match at all the check also fails.
# Usage: infra/ci/pin-consistency.sh [--expect REPO]... WORKFLOW -- SHIPPED_FILE...   Tests: pin-consistency.test.sh
set -eu
expect=""
while [ "${1:-}" = "--expect" ]; do
  [ -n "${2:-}" ] || { echo "pin-consistency: --expect needs a repository" >&2; exit 2; }
  expect="$expect $2"; shift 2
done
[ "$#" -ge 3 ] && [ "$2" = "--" ] || { echo "usage: $0 [--expect REPO]... WORKFLOW -- SHIPPED_FILE..." >&2; exit 2; }
wf=$1; shift 2
for f in "$wf" "$@"; do [ -r "$f" ] || { echo "pin-consistency: cannot read $f" >&2; exit 2; }; done
# Emit "repo digest file:line" for each pinned reference. Repo is normalised: tag dropped, and
# docker.io/ and library/ prefixes removed, so postgres, postgres:17-alpine and
# docker.io/library/postgres:17-alpine compare equal.
refs() {
  grep -noE '[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}' "$@" /dev/null | awk -F: '
    { file=$1; line=$2; ref=substr($0, length(file)+length(line)+3)
      at=index(ref, "@sha256:"); name=substr(ref, 1, at-1); dig=substr(ref, at+8)
      n=split(name, p, "/"); last=p[n]; c=index(last, ":"); if (c) last=substr(last, 1, c-1); p[n]=last
      repo=""; for (i=1;i<=n;i++) repo = repo (i>1?"/":"") p[i]
      sub(/^docker\.io\//, "", repo); sub(/^library\//, "", repo)
      print repo, dig, file ":" line }'
}
fail=0
# Unpinned image references fail: in shipped files every `image:` and `FROM` line, and in the
# workflow every `image:`/`container:` line, must carry @sha256:<64 hex>. (FROM of a named build
# stage would need an exception; our Dockerfiles have none.)
# FROM is checked only in shipped files: the workflow contains SQL such as "FROM pg_roles".
IMG='^[[:space:]]*(-[[:space:]]*)?(image|container):[[:space:]]*[^[:space:]#]'
unpinned=$( { grep -nE "$IMG" "$wf" /dev/null; grep -nE "$IMG|^FROM[[:space:]]" "$@" /dev/null; } \
  | grep -vE '@sha256:[0-9a-f]{64}' || true)
if [ -n "$unpinned" ]; then
  printf 'pin-consistency: unpinned image reference:\n%s\n' "$unpinned" >&2; fail=1
fi
shipped=$(refs "$@")
[ -n "$shipped" ] || { echo "pin-consistency: no pinned images in shipped files" >&2; exit 2; }
# Shipped files must agree with each other.
for repo in $(printf '%s\n' "$shipped" | awk '{print $1}' | sort -u); do
  n=$(printf '%s\n' "$shipped" | awk -v r="$repo" '$1==r {print $2}' | sort -u | wc -l)
  if [ "$n" -ne 1 ]; then
    echo "pin-consistency: $repo has $n different digests in shipped files:" >&2
    printf '%s\n' "$shipped" | awk -v r="$repo" '$1==r {print "  " $3 " " substr($2,1,12)}' >&2
    fail=1
  fi
done
# Workflow pins must match what ships.
checked=0; seen=""
while read -r repo dig loc; do
  [ -n "$repo" ] || continue
  want=$(printf '%s\n' "$shipped" | awk -v r="$repo" '$1==r {print $2; exit}')
  [ -n "$want" ] || continue          # CI-only image
  checked=$((checked + 1)); seen="$seen $repo"
  if [ "$dig" != "$want" ]; then
    echo "pin-consistency: $loc pins $repo at ${dig%"${dig#????????????}"}, but it ships at ${want%"${want#????????????}"}" >&2
    fail=1
  fi
done <<REFS
$(refs "$wf")
REFS
# A shipped repository named with a tag but no digest anywhere in the workflow (e.g. a
# `docker run redis:7-alpine` without a pin) also fails.
for repo in $(printf '%s\n' "$shipped" | awk '{print $1}' | sort -u); do
  bare=$(grep -noE "(^|[[:space:]\"'=])(docker\.io/)?(library/)?$repo:[A-Za-z0-9._-]+(@sha256:[0-9a-f]{64})?" "$wf" /dev/null \
    | grep -vE '@sha256:[0-9a-f]{64}' || true)
  if [ -n "$bare" ]; then
    printf 'pin-consistency: %s used without a digest:\n%s\n' "$repo" "$bare" >&2; fail=1
  fi
done
# The image of every docker run/create/pull (after joining backslash-continued lines) must not be a
# shipped repository without a digest, e.g. `docker run --rm redis sh`. The image is the first word
# after the subcommand that isn't an option or an option's value; options listed in BOOL take no
# value, every other `--opt value` / `-o value` consumes the next word (`--opt=value` is one word).
images=$(awk '
  BEGIN { n = split("--rm -d --detach -i -t -it -ti --init --read-only --privileged -q --quiet --all-tags -a", b, " ")
          for (i = 1; i <= n; i++) BOOL[b[i]] = 1 }
  { if (buf == "") start = NR; l = $0; cont = sub(/\\[[:space:]]*$/, "", l); buf = buf " " l
    if (cont) next
    w = split(buf, t, /[[:space:]]+/); buf = ""
    for (i = 1; i < w; i++) {
      if (t[i] != "docker" || (t[i+1] != "run" && t[i+1] != "create" && t[i+1] != "pull")) continue
      for (j = i + 2; j <= w; j++) {
        if (t[j] == "") continue
        if (substr(t[j], 1, 1) == "-") { if (!(t[j] in BOOL) && index(t[j], "=") == 0) j++; continue }
        img = t[j]; gsub(/["\047]/, "", img); print start, img; break
      }
    }
  }' "$wf")
for repo in $(printf '%s\n' "$shipped" | awk '{print $1}' | sort -u); do
  hit=$(printf '%s\n' "$images" | awk -v r="$repo" '
    { img = $2; if (img ~ /@sha256:[0-9a-f]{64}$/) next
      sub(/^docker\.io\//, "", img); sub(/^library\//, "", img); sub(/:[^\/]*$/, "", img)
      if (img == r) print $1 }')
  if [ -n "$hit" ]; then
    echo "pin-consistency: $repo used without a digest in a docker command at $wf line(s): $(echo $hit)" >&2; fail=1
  fi
done
# Every expected repository must be pinned in the workflow, and at least one pin must be checked.
for repo in $expect; do
  case " $seen " in *" $repo "*) ;; *) echo "pin-consistency: expected a pinned $repo in $wf, found none" >&2; fail=1 ;; esac
done
if [ "$checked" -eq 0 ]; then echo "pin-consistency: no workflow pin matched a shipped image" >&2; fail=1; fi
[ "$fail" = 0 ] || exit 1
echo "pin-consistency: ok ($checked workflow pin(s) match shipped images)"
