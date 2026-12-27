# Shared by setup.sh and backup.sh. Sourced from infra/.
# shellcheck shell=bash
[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
umask 077
DC=(docker compose -p aegis -f docker-compose.yml -f docker-compose.ingress.yml -f docker-compose.server.yml)

env_value() { sed -n "s/^$1=//p" .env; }

wait_ready() {
  local host; host=$(env_value AEGIS_HOST)
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 5 -o /dev/null -H "Host: $host" http://127.0.0.1:8080/api/health 2>/dev/null \
       && curl -fsS --max-time 5 -o /dev/null -H "Host: $host" http://127.0.0.1:8080/ 2>/dev/null; then
      echo "Aegis is answering."; return 0
    fi
    sleep 5
  done
  echo "Aegis did not start within 5 minutes. Look at: ${DC[*]} logs" >&2
  return 1
}
