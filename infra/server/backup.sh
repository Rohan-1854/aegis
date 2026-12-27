#!/bin/bash
# Backups of the database, the encrypted Vault files and the server's secrets. Guide: readme/hosting.md
#   sudo infra/server/backup.sh create
#   sudo infra/server/backup.sh restore FILE --replace    (erases what is on this server now)
# A backup holds the server's secrets, so keep it private. Vault contents inside it stay encrypted.
set -euo pipefail
file=${2:+$(realpath "$2")}
cd "$(dirname "$0")/.."
# shellcheck source=infra/server/common.sh
. server/common.sh
dir=${AEGIS_BACKUP_DIR:-/var/backups/aegis}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "${1:-}" in
create)
  mkdir -p "$dir"
  # The database first: every file it lists is then still there to copy.
  "${DC[@]}" exec -T db pg_dump -U aegis -Fc --create aegis > "$work/db.dump"
  "${DC[@]}" exec -T api tar -C /var/lib/aegis/vault -cf - . > "$work/files.tar"
  cp -a secrets .env "$work/"
  name="aegis-$(date -u +%Y%m%d-%H%M%S).tar.gz"
  tar -C "$work" -czf "$dir/$name.part" db.dump files.tar secrets .env
  mv "$dir/$name.part" "$dir/$name"
  find "$dir" -maxdepth 1 -name 'aegis-*.tar.gz' | sort -r | tail -n +8 | xargs -r rm --
  echo "$dir/$name"
  ;;
restore)
  [ -f "${file:-}" ] && [ "${3:-}" = --replace ] || { echo "Usage: backup.sh restore FILE --replace" >&2; exit 2; }
  tar -C "$work" -xzf "$file"
  for part in db.dump files.tar secrets/aegis_api_login .env; do
    [ -s "$work/$part" ] || { echo "$part is missing from the backup. Nothing was changed." >&2; exit 1; }
  done
  "${DC[@]}" --env-file "$work/.env" down -v --remove-orphans
  rm -rf secrets
  cp -a "$work/secrets" secrets
  cp -a "$work/.env" .env
  sed "s/@AEGIS_HOST@/$(env_value AEGIS_HOST)/" server/nginx.conf.template > server/nginx.conf
  chmod 444 server/nginx.conf
  "${DC[@]}" build api web
  "${DC[@]}" run --rm provision                          # starts the database and makes the roles
  "${DC[@]}" exec -T db pg_restore -U aegis -d postgres --clean --if-exists --create --exit-on-error < "$work/db.dump"
  "${DC[@]}" run --rm --no-deps -T --entrypoint tar api -C /var/lib/aegis/vault -xf - < "$work/files.tar"
  "${DC[@]}" up -d
  wait_ready
  ;;
*) echo "Usage: backup.sh create | restore FILE --replace" >&2; exit 2 ;;
esac
