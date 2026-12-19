#!/bin/sh
set -eu
# Keep the plaintext password out of command arguments and the config file.
digest=$(printf %s "${REDIS_PASSWORD:?missing limiter password}" | sha256sum | cut -d ' ' -f 1)
unset REDIS_PASSWORD
umask 077
config=$(mktemp)
maxmemory=${1:-96mb}
case "$maxmemory" in
  *[!0-9kKmMgGbB]*) echo "invalid maxmemory value" >&2; exit 2 ;;
esac
cat > "$config" <<EOF
user default off
user limiter on #$digest ~rl:* +ping +eval +time +zremrangebyscore +zcard +zrange +zadd +pexpire
maxmemory $maxmemory
maxmemory-policy noeviction
save ""
appendonly yes
appendfsync everysec
EOF
chown redis:redis "$config"
exec docker-entrypoint.sh redis-server "$config"
