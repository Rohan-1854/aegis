#!/bin/sh
# Compare sorted relative path + SHA-256 manifests of .next/static in two build-stage images.
# Usage: web-static-manifest-compare.sh IMAGE_A IMAGE_B [--tamper-second]
# Exit 0 identical, 1 different, 2 empty manifest or usage. Prints counts and differing paths only.
set -eu
[ $# -ge 2 ] || { echo "usage: $0 IMAGE_A IMAGE_B [--tamper-second]" >&2; exit 2; }
a=$1; b=$2; tamper=${3:-}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# The random build ID names one directory; it is replaced by <BUILD_ID> so contents can still be compared.
list='id=$(cat /app/.next/BUILD_ID); cd /app/.next/static && find . -type f | while IFS= read -r f; do sha256sum "$f"; done | sed "s#\./$id/#./<BUILD_ID>/#" | LC_ALL=C sort -k2'
docker run --rm "$a" sh -c "$list" > "$T/a"
if [ "$tamper" = "--tamper-second" ]; then
  # Control: append one byte to the first file before hashing image B.
  docker run --rm "$b" sh -c 'cd /app/.next/static && f=$(find . -type f -name "*.js" | LC_ALL=C sort | head -1) && printf x >> "$f" && cd /app && '"$list" > "$T/b"
else
  docker run --rm "$b" sh -c "$list" > "$T/b"
fi
na=$(wc -l < "$T/a"); nb=$(wc -l < "$T/b")
echo "manifest A: $na files; manifest B: $nb files"
[ "$na" -gt 0 ] && [ "$nb" -gt 0 ] || { echo "empty manifest"; exit 2; }
awk '{print $2}' "$T/a" > "$T/pa"; awk '{print $2}' "$T/b" > "$T/pb"
LC_ALL=C sort -c "$T/pa" && LC_ALL=C sort -c "$T/pb" || { echo "manifest not sorted"; exit 2; }
if cmp -s "$T/a" "$T/b"; then echo "identical: same $na paths and SHA-256 in both builds"; exit 0; fi
echo "paths only in A: $(comm -23 "$T/pa" "$T/pb" | wc -l); only in B: $(comm -13 "$T/pa" "$T/pb" | wc -l)"
comm -23 "$T/pa" "$T/pb" | head -20 | sed 's/^/  only in A: /'
comm -13 "$T/pa" "$T/pb" | head -20 | sed 's/^/  only in B: /'
join -j 2 "$T/a" "$T/b" 2>/dev/null | awk '$2 != $3 {print "  hash differs: " $1}' | head -40
exit 1
