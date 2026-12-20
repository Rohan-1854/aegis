#!/bin/sh
# Fail if CI tests a different image than ships (chat.md #184). For every digest-pinned image in
# the workflow whose repository also appears in a shipped file (Compose or Dockerfile), the digest
# must be identical. Each shipped repository must also have exactly one digest across all shipped
# files. CI-only images (e.g. semgrep) are allowed. Example of the drift this stops: Dependabot
# PR #25 moved Redis in Compose to 8.12.2 while the limiter tests kept running 7.4.12.
# Unpinned references to images (image:, container:, FROM, or a shipped repo:tag) fail too.
# Usage: infra/ci/pin-consistency.sh WORKFLOW -- SHIPPED_FILE...   Tests: pin-consistency.test.sh
set -eu
[ "$#" -ge 3 ] && [ "$2" = "--" ] || { echo "usage: $0 WORKFLOW -- SHIPPED_FILE..." >&2; exit 2; }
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
checked=0
while read -r repo dig loc; do
  [ -n "$repo" ] || continue
  want=$(printf '%s\n' "$shipped" | awk -v r="$repo" '$1==r {print $2; exit}')
  [ -n "$want" ] || continue          # CI-only image
  checked=$((checked + 1))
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
[ "$fail" = 0 ] || exit 1
echo "pin-consistency: ok ($checked workflow pin(s) match shipped images)"
