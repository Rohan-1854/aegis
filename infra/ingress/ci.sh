#!/bin/sh
# CI run of the reference ingress (docs/design/INGRESS.md): throwaway secrets and certificate,
# real Compose stack (db, redis, migrate, api, web, nginx), checks from two client containers.
# Never run against a stack holding real data: it writes test secrets into infra/secrets.
set -eu
cd "$(dirname "$0")/.."
P="aegis-ingress-ci"
DC="docker compose -p $P --env-file ingress-ci.env -f docker-compose.yml -f docker-compose.ingress.yml"

python3 postgres/create_secrets.py
: > secrets/scanner-ca.pem          # the API loads the scanner CA only when it calls the scanner
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" -keyout secrets/ingress.key -out secrets/ingress.crt 2>/dev/null
chmod 444 secrets/ingress.key secrets/ingress.crt
umask 077
{
  echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
  echo "REDIS_PASSWORD=$(openssl rand -hex 24)"
  echo "SCANNER_TOKEN=$(openssl rand -hex 32)"
  echo "INGRESS_PORT=8443"
} > ingress-ci.env

TOKDIR=""
cleanup() {
  [ -n "$TOKDIR" ] && rm -rf "$TOKDIR"
  $DC logs --no-color --tail 40 provision migrate api web ingress || true
  $DC down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Pre-pull every pinned image (Compose services and Dockerfile bases) with bounded retries, so a
# transient registry timeout doesn't fail the run. The list is read from the files themselves.
IMAGES=$(grep -hoE '(image:|FROM) +[^ ]+@sha256:[0-9a-f]{64}' docker-compose.yml docker-compose.ingress.yml \
  ../backend/Dockerfile ../apps/web/Dockerfile | awk '{print $2}' | sort -u)
# shellcheck disable=SC2086  # one image reference per word
sh ci/pull-retry.sh $IMAGES
$DC up -d --build ingress
# Ready when both the API and web answer through nginx (TLS verified against the test certificate).
for i in $(seq 1 60); do
  if curl -fsS --max-time 5 --cacert secrets/ingress.crt --resolve localhost:8443:127.0.0.1 https://localhost:8443/api/health >/dev/null 2>&1 \
     && curl -fsS --max-time 5 --cacert secrets/ingress.crt --resolve localhost:8443:127.0.0.1 https://localhost:8443/ >/dev/null 2>&1; then
    echo "stack ready after $((i * 5)) s"; break
  fi
  [ "$i" = 60 ] && { echo "stack not ready after 300 s"; exit 1; }
  sleep 5
done

# One signed-in test user, inserted by the database superuser (the API has no sign-up without a passkey).
TOKEN=$(openssl rand -hex 32)
HASH=$(printf %s "$TOKEN" | sha256sum | cut -d' ' -f1)
UID_=$(python3 -c 'import uuid; print(uuid.uuid4())')
$DC exec -T db psql -v ON_ERROR_STOP=1 -q -U aegis -d aegis <<SQL
INSERT INTO users (id, username, display_name, webauthn_user_handle, created_at)
  VALUES ('$UID_', 'ingress-ci', 'Ingress CI', decode('$(openssl rand -hex 32)', 'hex'), now());
INSERT INTO sessions (id, token_hash, user_id, created_at, last_seen_at, expires_at, revoked)
  VALUES ('$(python3 -c 'import uuid; print(uuid.uuid4())')', '$HASH', '$UID_', now(), now(), now() + interval '1 hour', false);
SQL
TOKDIR=$(mktemp -d); printf %s "$TOKEN" > "$TOKDIR/token"
chmod 755 "$TOKDIR"; chmod 444 "$TOKDIR/token"   # read by the image's non-root user (uid 10001)

IMG=$($DC images -q api | head -1)
run_client() {  # $1 = address on the public network, then check.py arguments
  ip=$1; shift
  docker run --rm --network "${P}_ingress_public" --ip "$ip" --read-only --cap-drop ALL \
    -v "$PWD/ingress/check.py:/check.py:ro" -v "$PWD/secrets/ingress.crt:/run/ingress-ca.crt:ro" \
    -v "$TOKDIR:/tok:ro" --entrypoint python "$IMG" /check.py "$@"
}
run_client 10.91.0.50 client-a /tok/token
run_client 10.91.0.51 client-b
run_client 10.91.0.52 client-c

# Web can no longer reach the API (neither the old service name nor the API's address).
$DC exec -T web node -e '
  const t = (u) => fetch(u, { signal: AbortSignal.timeout(3000) }).then(() => 1, () => 0);
  Promise.all([t("http://api:8000/api/health"), t("http://10.90.0.20:8000/api/health")])
    .then((r) => { console.log(r.some(Boolean) ? "FAIL web reached the API" : "PASS web cannot reach the API");
                   process.exit(r.some(Boolean) ? 1 : 0); });'
echo "ingress checks passed"
