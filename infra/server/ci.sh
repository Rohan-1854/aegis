#!/bin/bash
# CI: the whole server setup on a throwaway machine, without Tailscale. Never run it on a real server.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "${CI:-}" = true ] || { echo "Only for CI: it erases the Aegis data on this machine." >&2; exit 1; }
HOST=aegis.example.ts.net
export AEGIS_BACKUP_DIR=/tmp/aegis-backups
DC=(sudo docker compose -p aegis -f docker-compose.yml -f docker-compose.ingress.yml -f docker-compose.server.yml)
trap 'status=$?; [ $status = 0 ] || "${DC[@]}" logs --no-color --tail 40; exit $status' EXIT
fail() { echo "FAIL $1"; exit 1; }
pass() { echo "PASS $1"; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$@"; }
sql() { "${DC[@]}" exec -T db psql -v ON_ERROR_STOP=1 -qtAX -U aegis -d aegis -c "$1"; }
sign_in() { code -X POST -H "Host: $HOST" -H "Origin: https://$HOST" -H 'Content-Type: application/json' -H "X-Forwarded-For: $1" -d '{}' http://127.0.0.1:8080/api/auth/login/options; }
healthy() {
  for _ in $(seq 1 40); do
    bad=$("${DC[@]}" ps --format '{{.Service}} {{.State}} {{.Health}}' | awk '$2 != "running" || ($3 != "" && $3 != "healthy")')
    [ -n "$bad" ] || { pass "$1"; return 0; }
    sleep 5
  done
  fail "$1: $bad"
}

IMAGES=$(grep -hoE '(image:|FROM) +[^ ]+@sha256:[0-9a-f]{64}' docker-compose.yml docker-compose.ingress.yml \
  ../backend/Dockerfile ../apps/web/Dockerfile | awk '{print $2}' | sort -u)
# shellcheck disable=SC2086
sudo sh ci/pull-retry.sh $IMAGES

sudo server/setup.sh --test-host "$HOST"
healthy "every service is running and healthy"
for s in db redis api worker notifier scanner web ingress; do
  "${DC[@]}" ps --services --status running | grep -qx "$s" || fail "$s is not running"
done
[ "$("${DC[@]}" ps --format json | jq -r '.Publishers[]? | select(.PublishedPort > 0) | "\(.URL):\(.PublishedPort)"' | sort -u)" = 127.0.0.1:8080 ] \
  && pass "only 127.0.0.1:8080 is published" || fail "published ports"
[ "$(code -H "Host: $HOST" http://127.0.0.1:8080/docs)" = 404 ] && pass "no API docs in production" || fail "docs"
[ "$(code -H 'Host: evil.example' http://127.0.0.1:8080/)" = 421 ] && pass "another site name is refused" || fail "host"
[ "$(code -X POST -H "Host: $HOST" -H 'Origin: https://evil.example' http://127.0.0.1:8080/api/auth/login/options)" = 403 ] \
  && pass "another website can't make requests" || fail "origin"

for _ in $(seq 1 10); do sign_in 100.64.0.1 >/dev/null; done
[ "$(sign_in 100.64.0.1)" = 429 ] && pass "one device is limited" || fail "limit"
[ "$(sign_in '1.2.3.4, 100.64.0.1')" = 429 ] && pass "a made-up address doesn't escape the limit" || fail "forged"
[ "$(sign_in 100.64.0.2)" = 200 ] && pass "another device is not limited" || fail "separate limits"

# Scanner and notifier over their pinned certificates, as the API and the worker reach them.
"${DC[@]}" exec -T api python -c "
import ssl, urllib.request as u
print(u.urlopen('https://scanner:8100/health', context=ssl.create_default_context(cafile='/run/secrets/scanner-ca.pem'), timeout=5).status)" | grep -qx 200 \
  && pass "the API reaches the scanner over TLS" || fail "scanner"
"${DC[@]}" exec -T worker python -c "
import ssl, urllib.request as u
print(u.urlopen('https://notifier:8200/healthz', context=ssl.create_default_context(cafile='/run/secrets/scanner-ca.pem'), timeout=5).status)" | grep -qx 200 \
  && pass "the worker reaches the notifier over TLS" || fail "notifier"

sql "INSERT INTO users (id, username, display_name, webauthn_user_handle, created_at)
     VALUES (gen_random_uuid()::text, 'server-ci', 'Server CI', '\\x0102', now())"
"${DC[@]}" exec -T api sh -c 'mkdir -p /var/lib/aegis/vault/ci && echo kept > /var/lib/aegis/vault/ci/file'
before=$(sudo sh -c "sha256sum .env secrets/*" | sha256sum)

sudo systemctl restart docker
healthy "everything comes back after a restart"

sudo -E server/setup.sh --test-host "$HOST"
[ "$(sudo sh -c "sha256sum .env secrets/*" | sha256sum)" = "$before" ] && pass "running setup again keeps every secret" || fail "secrets changed"
! sudo server/setup.sh --test-host other.example.ts.net 2>/dev/null && pass "a changed address is refused" || fail "address"

file=$(sudo -E server/backup.sh create)
[ "$(sudo stat -c %a "$file")" = 600 ] && pass "the backup is private" || fail "backup permissions"
# A brand-new server: no data, no settings, only the backup file.
"${DC[@]}" down -v
sudo rm -rf secrets .env server/nginx.conf
sudo -E server/backup.sh restore "$file" --replace
healthy "restored on an empty server"
[ "$(sql "SELECT display_name FROM users WHERE username = 'server-ci'")" = "Server CI" ] && pass "accounts came back" || fail "accounts"
[ "$("${DC[@]}" exec -T api cat /var/lib/aegis/vault/ci/file)" = kept ] && pass "Vault files came back" || fail "files"
[ "$(sudo sh -c "sha256sum .env secrets/*" | sha256sum)" = "$before" ] && pass "secrets came back" || fail "restored secrets"
[ "$(sign_in 100.64.0.3)" = 200 ] && pass "the restored API can use its database" || fail "restored API"
echo "server checks passed"
