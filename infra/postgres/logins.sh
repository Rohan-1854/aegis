#!/bin/sh
# Run without a TTY in the PostgreSQL init container. Never print passwords.
(
    set -eu
    for role in aegis_migrator aegis_api_login aegis_worker_login; do
        file="/run/secrets/$role"
        test -s "$file"
        awk 'NF { found=1 } END { exit !found }' "$file"
        # psql hashes the password client-side. Input files contain one line with LF.
        cat "$file" "$file" | psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "\password $role"
    done
    psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
BEGIN;
ALTER ROLE aegis_migrator LOGIN;
ALTER ROLE aegis_api_login LOGIN;
ALTER ROLE aegis_worker_login LOGIN;
COMMIT;
SQL
)
