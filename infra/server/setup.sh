#!/bin/bash
# Installs or updates Aegis on a Ubuntu server. Safe to run again. Guide: readme/hosting.md
#   sudo infra/server/setup.sh
#   sudo infra/server/setup.sh --test-host NAME     (CI: no packages, no Tailscale, no timer)
# Aegis stays private: Tailscale Serve, never Funnel. No port is opened to the internet.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=infra/server/common.sh
. server/common.sh

host=""
if [ "${1:-}" = --test-host ]; then
  host=${2:?a name is needed}
else
  export DEBIAN_FRONTEND=noninteractive
  . /etc/os-release
  [ "$ID" = ubuntu ] || { echo "This needs Ubuntu." >&2; exit 1; }
  apt-get update -q
  apt-get install -yq docker.io docker-compose-v2 docker-buildx unattended-upgrades python3 openssl curl jq
  if ! command -v tailscale >/dev/null; then
    base=https://pkgs.tailscale.com/stable/ubuntu/$VERSION_CODENAME
    curl -fsSL "$base.noarmor.gpg" -o /usr/share/keyrings/tailscale-archive-keyring.gpg
    curl -fsSL "$base.tailscale-keyring.list" -o /etc/apt/sources.list.d/tailscale.list
    chmod 644 /usr/share/keyrings/tailscale-archive-keyring.gpg /etc/apt/sources.list.d/tailscale.list
    apt-get update -q
    apt-get install -yq tailscale
  fi
  # Keep container logs from filling the disk.
  if [ ! -e /etc/docker/daemon.json ]; then
    mkdir -p /etc/docker
    echo '{ "log-driver": "local", "log-opts": { "max-size": "10m", "max-file": "3" } }' > /etc/docker/daemon.json
    systemctl restart docker
  fi
  # Prints a sign-in link the first time and waits for it.
  [ "$(tailscale status --json | jq -r .BackendState)" = Running ] || tailscale up --hostname=aegis
  host=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
fi
[[ "$host" =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]] || { echo "No usable address (got '$host')." >&2; exit 1; }

# --- Settings and secrets: made once, then kept
if [ -f .env ] && [ "$(env_value AEGIS_HOST)" != "$host" ]; then
  echo "This server was set up as $(env_value AEGIS_HOST), but is now called $host. Passkeys only work at the first name, so nothing was changed." >&2
  exit 1
fi
[ -d secrets ] || python3 postgres/create_secrets.py
[ -s secrets/notifier_token ] || openssl rand -hex 32 > secrets/notifier_token
chmod 444 secrets/notifier_token
if [ ! -f .env ]; then
  {
    echo "AEGIS_HOST=$host"
    echo "AEGIS_ENV=production"
    echo "APP_URL=https://$host"
    echo "POSTGRES_PASSWORD=$(openssl rand -hex 32)"
    echo "REDIS_PASSWORD=$(openssl rand -hex 32)"
    echo "SCANNER_TOKEN=$(openssl rand -hex 32)"
  } > .env.new
  mv .env.new .env
fi
sed "s/@AEGIS_HOST@/$host/" server/nginx.conf.template > server/nginx.conf
chmod 444 server/nginx.conf

# --- An update starts with a backup of what is there now
if [ -n "$("${DC[@]}" ps -q --status running db)" ]; then server/backup.sh create; fi

"${DC[@]}" build api web

tool() { docker run --rm --network none --user 0 -v "$PWD/../backend/tools:/app/tools:ro" -v "$PWD/secrets:/out" aegis-backend:server python -m "tools.$1" /out; }
# Internal certificates last a year; replace them when under 60 days are left.
if ! openssl x509 -checkend 5184000 -noout -in secrets/scanner.crt >/dev/null 2>&1; then
  rm -f secrets/scanner-ca.pem secrets/scanner.crt secrets/scanner.key secrets/notifier.crt secrets/notifier.key
  tool make_scanner_tls
  renewed=1
fi
if [ ! -s secrets/vapid_private_key ]; then
  rm -f secrets/vapid_private_key
  public=$(tool make_vapid)
  { echo "$public"; echo "VAPID_SUBJECT=https://$host"; } >> .env
  chmod 444 secrets/vapid_private_key
fi

"${DC[@]}" up -d --remove-orphans
[ -z "${renewed:-}" ] || "${DC[@]}" restart scanner notifier api worker
"${DC[@]}" restart ingress   # picks up a changed nginx.conf
wait_ready

if [ "${1:-}" != --test-host ]; then
  cat > /etc/systemd/system/aegis-backup.service <<UNIT
[Unit]
Description=Aegis backup
[Service]
Type=oneshot
ExecStart=$PWD/server/backup.sh create
UNIT
  cat > /etc/systemd/system/aegis-backup.timer <<UNIT
[Unit]
Description=Aegis backup every night
[Timer]
OnCalendar=*-*-* 21:30:00 UTC
Persistent=true
[Install]
WantedBy=timers.target
UNIT
  chmod 644 /etc/systemd/system/aegis-backup.service /etc/systemd/system/aegis-backup.timer
  systemctl daemon-reload
  systemctl enable --now aegis-backup.timer
  tailscale serve --bg 8080
  if tailscale serve status --json | jq -e '[.AllowFunnel // {} | .[]] | any' >/dev/null; then
    tailscale serve --https=443 off
    echo "Tailscale Funnel is on, which would make Aegis public. The address was closed. Turn Funnel off and run this again." >&2
    exit 1
  fi
fi
echo "Aegis is running at https://$host"
