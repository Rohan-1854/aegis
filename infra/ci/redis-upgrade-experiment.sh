#!/bin/bash
# ONE-OFF EXPERIMENT on a throwaway branch (do not merge; chat.md #217-#219).
# Redis 7.4.12 writes a limiter AOF on a fresh disposable volume and stops cleanly; 8.12.2 then starts
# on that same volume. Reports sanitized load events, failure categories, file names and sizes, and
# command counts only. Raw logs stay in a private temp dir on the runner. Run from backend/ with
# REDIS_PASSWORD and TEST_REDIS_PASSWORD set (the same random CI password as the main limiter).
set -euo pipefail
R7=redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe
R8=redis:8-alpine@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2
C=limiter-upgrade
VOL="limiter-upgrade-$(openssl rand -hex 4)"
PORT=6382
LOGS="$(mktemp -d)"
cleanup() { docker rm -fv "$C" >/dev/null 2>&1 || true; docker volume rm "$VOL" >/dev/null 2>&1 || true; rm -rf "$LOGS"; }
trap cleanup EXIT
sh ../infra/ci/pull-retry.sh "$R7" >/dev/null
sh ../infra/ci/pull-retry.sh "$R8" >/dev/null
start() {
  docker run --detach --name "$C" --publish "127.0.0.1:$PORT:6379" --env REDIS_PASSWORD --memory 64m \
    --volume "$VOL:/data" --volume "$GITHUB_WORKSPACE/infra/redis-limiter.sh:/limiter.sh:ro" \
    "$1" sh /limiter.sh >/dev/null
}
remaining() {  # seconds left in the probe's window for TEST_RESTART_KEY; prints a number only
  python - <<'PY'
import os
from app.core.config import Settings
from app.core.limits import RedisLimiter
lim = RedisLimiter(Settings(redis_host="127.0.0.1", redis_port=int(os.environ["TEST_REDIS_PORT"]),
                            redis_password=os.environ["TEST_REDIS_PASSWORD"]))
try:
    print(lim.retry_after(os.environ["TEST_RESTART_KEY"], 1, 300))
finally:
    lim.client.close()
PY
}
count() {  # exact, case-insensitive command lines in the incr AOF after removing CR
  docker run --rm -v "$VOL:/data" "$R8" sh -c "cat /data/appendonlydir/*.incr.aof | tr -d '\r' | grep -ixc '$1' || true"
}
export TEST_REDIS_PORT=$PORT
export TEST_RESTART_KEY="$(openssl rand -hex 16)"

start "$R7"
docker exec "$C" redis-server --version | grep -qF "v=7.4.12 "
echo "seed server: v=7.4.12 (digest 7f7d30b7…)"
python -m tools.limiter_restart seed
before=$(remaining)
docker stop "$C" >/dev/null
exit7=$(docker inspect -f '{{.State.ExitCode}}' "$C")
docker logs "$C" > "$LOGS/r7.log" 2>&1
docker rm "$C" >/dev/null
[ "$exit7" = 0 ] || { echo "7.4.12 did not exit cleanly (exit code $exit7)"; exit 1; }
echo "7.4.12 stopped cleanly: exit code 0"
echo "files on the volume (size name):"
docker run --rm -v "$VOL:/data" "$R8" sh -c 'ls -ln /data/appendonlydir' | awk 'NF>=9 {print "  " $5, $9}'
echo "incr AOF command lines: PEXPIREAT=$(count pexpireat) PEXPIRE=$(count pexpire) ZADD=$(count zadd)"

start "$R8"
docker exec "$C" redis-server --version | grep -qF "v=8.12.2 "
echo "load server: v=8.12.2 (digest 7c001f90…)"
result=present
python -m tools.limiter_restart verify >/dev/null 2>&1 || result=missing
after=0
[ "$result" = present ] && after=$(remaining)
docker logs "$C" > "$LOGS/r8.log" 2>&1
grep -q "Ready to accept connections" "$LOGS/r8.log" || { echo "8.12.2 did not report ready"; exit 1; }
echo "8.12.2 started on the 7.4.12 volume and reported ready"
echo "8.12.2 load events (matched phrases only):"
grep -oE "Reading RDB base file on AOF loading|Successfully loaded RDB base file|DB loaded from (base|incr) file [^ ]+\.aof|DB loaded from append only file|Done loading RDB" "$LOGS/r8.log" \
  | sed -E 's/file [^ ]+\.aof/file <aof>/' | sort | uniq -c | sed 's/^/  /' || true
for cat in "Bad file format" "NOPERM" "Unrecoverable" "corrupt" "truncated"; do
  echo "  failure category '$cat': $(grep -ic "$cat" "$LOGS/r8.log" || true) line(s) in 8.12.2 log, $(grep -ic "$cat" "$LOGS/r7.log" || true) in 7.4.12 log"
done
echo "upgrade result: window $result after 8.12.2 load; remaining seconds before stop=$before, after load=$after"
