# Private staging on one Linux VM

**UNVERIFIED on a staging host.** This is a rehearsal with synthetic data for the web UI,
API, database, limiter and TLS ingress. It follows the ingress test's service selection
(`infra/ingress/ci.sh:36-45`). It leaves the scanner, worker and notifier stopped.
Scanning, delivery, real accounts, passkeys and public access are out of scope.
Keep all gates in [release readiness](RELEASE-READINESS.md) open. Do not run
`infra/ingress/ci.sh` on staging. It writes test secrets and deletes volumes on exit
(lines 4-29). Never attach a production volume or use personal data.

## Before renting anything

1. Wait for explicit approval for the provider, cost and host. In that provider's console,
   select a dedicated supported Linux VM with persistent local storage. Use the provider's
   private access option if available. Set its inbound firewall to deny by default and
   allow SSH only from the operator's trusted address. Leave web and database ports closed.
   Stop if the host is shared with untrusted users. Loopback is reachable from the host.
2. Each approved operator creates a separate passphrase-protected key on their own machine
   with [ssh-keygen](https://man.openbsd.org/ssh-keygen.1), for example
   `ssh-keygen -t ed25519 -f ~/.ssh/aegis_stage`. Stop if that filename exists.
   Give the VM owner only the **.pub** file over an authenticated channel. Verify its
   fingerprint together with `ssh-keygen -lf ~/.ssh/aegis_stage.pub`. Never send the
   private file, passphrase, account password or cloud token in chat.
3. Add the public key to the named operator account through the provider's key setup.
   Check the cost again before creating the VM. Record the host and login name privately.
   Verify the SSH host key fingerprint through the provider console before accepting the
   first connection. Stop on any mismatch. Revoke the operator's public key when access ends.
4. Use a patched [Docker Engine](https://docs.docker.com/engine/install/) version 28 or
   newer with a local daemon and [Compose 2.24.4 or newer](https://docs.docker.com/reference/compose-file/merge/)
   for `!override`. Older engines have a [localhost publishing caveat](https://docs.docker.com/engine/network/port-publishing/).
   Only a trusted administrator should operate Docker. Check `docker version`,
   `docker compose version` and `docker context show`. Stop on remote contexts, port 443
   conflicts, conflicting routes for the subnets in `infra/docker-compose.ingress.yml:50-65`
   or insufficient disk space. Host capacity is UNVERIFIED.
5. On the VM use a clean, private checkout of the reviewed main commit. Verify
   `git rev-parse HEAD` against the approved commit and require empty `git status --short`.
   Stop if Python 3.13 is unavailable. Review any version change first (`backend/Dockerfile:2`).
   Use a fresh Bash login without exported Compose or application settings. Install Git,
   curl, OpenSSL and Python 3.13 with venv support. Work from the repository root.
   Never print resolved Compose configuration, environment variables or raw logs into chat.

## First start only

Use one Bash session. Stop on errors. A failed partial setup needs inspection before retry.
Never regenerate passwords for existing data. These checks assume a dedicated fresh VM.

```bash
set -euo pipefail
set +x
umask 077
test ! -e infra/.env
test ! -e infra/secrets
test ! -e .venv
volumes=$(docker volume ls -q)
containers=$(docker ps -aq)
test -z "$volumes" && test -z "$containers" || exit 1
git check-ignore -q infra/.env
git check-ignore -q infra/secrets/ingress.key
python3.13 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r backend/requirements.txt
.venv/bin/python infra/postgres/create_secrets.py
.venv/bin/python backend/tools/make_scanner_tls.py infra/secrets
test "$(stat -c %a infra/secrets)" = 700
set -C
for name in POSTGRES_PASSWORD REDIS_PASSWORD SCANNER_TOKEN; do
  value=$(openssl rand -hex 32)
  test "${#value}" = 64
  printf '%s=%s\n' "$name" "$value"
done > infra/.env
unset value
set +C
printf '%s\n' 'APP_URL=https://localhost' 'INGRESS_PORT=443' 'AEGIS_ENV=development' >> infra/.env
test "$(stat -c %a infra/.env)" = 600
openssl req -x509 -newkey rsa:3072 -nodes -days 7 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout infra/secrets/ingress.key \
  -out infra/secrets/ingress.crt
chmod 444 infra/secrets/ingress.key infra/secrets/ingress.crt
openssl x509 -in infra/secrets/ingress.crt -noout -fingerprint -sha256 -dates
```

Never relax mode 0700 on `infra/secrets`. Individual bind mounts must
be readable by the container users (`infra/postgres/create_secrets.py:7-26`,
`infra/docker-compose.ingress.yml:15-20`). Keep that directory private even during backup.
The ingress key stays on the VM. Stop at certificate expiry and replace the certificate
and key together before resuming. The API uses development settings for this isolated
rehearsal (`infra/docker-compose.yml:91-109`). Never expose this configuration publicly.
The API skips its own HSTS header (`backend/app/core/security.py:44-45`). Its session cookie
is Secure here because the only allowed origin is HTTPS (`Settings.secure_cookies`). It registers docs and schema routes
and skips production host validation. CORS still uses configured origins
(`backend/app/main.py:41-58`). These are API settings. Route exposure through nginx
and any other development differences remain UNVERIFIED.

## Start and check

Use the same project name and files for every command. Recreate the function in a new shell.
The dependency chain provisions roles and requires Alembic upgrade and check before the API
starts (`infra/docker-compose.yml:35-56,72-82,123-126`).

```bash
stage() {
  docker compose -p aegis-stage --env-file infra/.env -f infra/docker-compose.yml \
    -f infra/docker-compose.ingress.yml "$@"
}
stage config --quiet
stage up -d --build ingress
stage ps -a
stage port ingress 8443
```

Require provision and migrate to have exited successfully. Verify the only published
endpoint is `127.0.0.1:443` for ingress. Stop immediately with `stage stop` if the
bindings differ. Wait for API health, then run the checks below. If any fails, stop
and investigate locally. Do not disable certificate checks or widen network access.

```bash
for path in /api/health / /login; do
  code=$(curl --noproxy '*' --silent --show-error --max-time 10 --output /dev/null \
    --write-out '%{http_code}' --cacert infra/secrets/ingress.crt \
    --resolve localhost:443:127.0.0.1 "https://localhost$path")
  test "$code" = 200 || exit 1
done
```

## Private access and shutdown

From the operator's workstation, copy **only** `infra/secrets/ingress.crt` over the
verified SSH connection. Compare its OpenSSL fingerprint with the VM result. Keep trust
local to curl. In a dedicated terminal use [SSH local forwarding](https://man.openbsd.org/ssh.1)
with the actual account and host substituted for `operator@host`.

```bash
ssh -i ~/.ssh/aegis_stage -o IdentitiesOnly=yes -o ExitOnForwardFailure=yes \
  -N -L 127.0.0.1:443:127.0.0.1:443 operator@host
```

Stop if local port 443 is busy or requires elevated access. Do not run SSH as root.
Port 8443 changes the origin and would require a separate origin and app URL review.
In another terminal repeat the curl loop using the local certificate path. Keep
`https://localhost` unchanged to match `infra/docker-compose.ingress.yml:39` and
`infra/docker-compose.yml:104`. Record commit, date, versions, published binding,
migration exit codes and HTTP status codes only. These checks do not establish privacy
or passkey behavior.

End forwarding with Ctrl+C. On the VM run `stage stop` and `stage ps -a`. To remove
containers and networks while keeping named volumes, use
[`stage down`](https://docs.docker.com/reference/cli/docker/compose/down/) without
volume flags. Keep the same checkout, secrets, project name and persistent disk.
Never prune volumes. Stop before any upgrade or restore until a separate backup and
rollback plan is approved. Stopping containers does not cancel a hosting subscription.
