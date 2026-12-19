#!/bin/sh
# Run without a TTY in the PostgreSQL init/provision container. Never print passwords.
(
    set -eu
    script=$(mktemp)
    trap 'rm -f "$script"' 0
    printf '%s\n' \
        '\password aegis_migrator' \
        '\password aegis_api_login' \
        '\password aegis_worker_login' > "$script"
    for role in aegis_migrator aegis_api_login aegis_worker_login; do
        file="/run/secrets/$role"
        test -s "$file"
        awk 'NF { found=1 } END { exit !found }' "$file"
    done
    # With -f, psql's password prompts read from stdin and hash client-side.
    cat /run/secrets/aegis_migrator /run/secrets/aegis_migrator \
        /run/secrets/aegis_api_login /run/secrets/aegis_api_login \
        /run/secrets/aegis_worker_login /run/secrets/aegis_worker_login \
        | psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f "$script"
    psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
BEGIN;
ALTER ROLE aegis_migrator LOGIN;
ALTER ROLE aegis_api_login LOGIN;
ALTER ROLE aegis_worker_login LOGIN;
COMMIT;
SQL
)
