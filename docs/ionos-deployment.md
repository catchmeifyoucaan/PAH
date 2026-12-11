# IONOS production deployment

This deployment runs Open·kritt on a Linux VPS and leaves the existing IONOS Web
Hosting account in place for the domain and mailboxes. It does not use the Web
Hosting MariaDB database: Open·kritt needs PostgreSQL and a Docker host for its
isolated scan runners.

## VPS and DNS

Use a dedicated VPS with at least 4 vCPU, 8 GiB RAM, and 100 GiB of disk. Keep at
least 20 GiB free because the engine pauses new scan containers below that floor.
The Compose configuration starts with one concurrent scan. A single VPS remains a
single failure domain, but the app and worker no longer depend on your laptop.

Create an A record such as `openkritt.your-domain.example` pointing to the VPS IPv4
address. Only add an AAAA record if the VPS has working IPv6 and its firewall permits
80/443 over IPv6. Leave the domain's MX, SPF, DKIM, DMARC, and other mail DNS records
unchanged. Allow inbound TCP 80 and 443 for Caddy's HTTPS certificate and app traffic;
restrict SSH to your administrative IPs. Port 7373 is not published: Caddy proxies
the scan-only OAST callback path while a verifier is running.

Install Docker Engine and the Docker Compose plugin on a clean Linux VPS, then clone
this repository to `/opt/open-kritt`. Keep the repo on a filesystem with enough free
space for the database and scan artifacts.

## Configure secrets

Create the private deployment environment file:

```sh
cd /opt/open-kritt
umask 077
cp deploy/ionos/env.production.example .env.production
chmod 600 .env.production
openssl rand -hex 32
```

Use the generated hex string as `POSTGRES_PASSWORD`. Generate a second, different
hex string for `OPEN_KRITT_BOX_VAULT_KEY`. Generate a long random value for
`EXECUTOR_VIEW_ACCESS_TOKEN`. Set `OPEN_KRITT_DOMAIN`, `OPEN_KRITT_PUBLIC_URL`, and
the matching callback hostname. These values are required to start production.

Create the UI password hash without putting the plaintext password in shell history,
then base64-encode the hash before adding it to `.env.production`. Compose can
otherwise treat the hash's `$` delimiters as interpolation syntax:

```sh
docker run --rm -it caddy:2.11.9-alpine caddy hash-password | base64 | tr -d '\n'
```

Caddy reads the password from the terminal without echoing it. Put the command's
base64 output in `OPEN_KRITT_AUTH_HASH_B64` and choose the matching
`OPEN_KRITT_AUTH_USER`. The Caddy container decodes the hash at startup. The same
HTTPS Basic Auth barrier protects the UI and API. The database, backend,
executor-view, and engine ports are not published on the VPS.

Set provider credentials using the existing Accounts page or environment values.
For the two test mailboxes, use the existing IMAP mailbox setup with
`imap.ionos.com`, port `993`, and SSL/TLS. Store only accounts intended for authorized
testing.

## Start the stack

```sh
cd /opt/open-kritt
sudo bash ./scripts/ionos-prepare.sh
sudo bash ./scripts/ionos-deploy.sh
```

The deployment builds the production frontend and backend images, the engine, and
the pinned web-runner image. It starts Caddy, the static frontend, API, engine,
executor-view, and PostgreSQL 16. Caddy obtains and renews HTTPS certificates after
DNS points to the VPS and ports 80/443 are reachable. The production Compose file
does not change the existing development Compose flow.

Check service health and the public uptime endpoint:

```sh
docker compose --env-file .env.production -f deploy/ionos/docker-compose.production.yml ps
curl -fsS https://openkritt.your-domain.example/health
```

Configure an external uptime monitor to check `https://openkritt.your-domain.example/health`
for HTTP 200. This health route exposes no app data and is intentionally available
without Basic Auth.

The engine controls the VPS Docker socket to create isolated runners. Keep this VPS
dedicated to Open·kritt, restrict SSH, and do not put unrelated sensitive workloads
on the same Docker host.

## Box connection and scan scope

Open Settings → Box browser connection and choose **Connect with Box OAuth**. This
creates an Open·kritt OAuth authorization separate from the Box connection in
ChatGPT. The server stores the OAuth token encrypted with
`OPEN_KRITT_BOX_VAULT_KEY`; the key is required after a restart and must be included
in the protected recovery material.

Health check only verifies the remote MCP connection and counts browser actions. It
does not expose Box shell, filesystem, or desktop tools to scan models. Box remains
blocked as a live scan browser. Open·kritt's scope proxy currently runs in its scan
environment, while Box's remote Chrome runs outside it; a successful Box login does
not prove that remote redirects or subresources obey scan scope. Playwright remains
the active browser until a separate Box worker can route all target traffic through
the per-scan authenticated scope proxy and pass out-of-scope redirect, subresource,
IdP auth-only, and profile-cleanup checks. Do not use Box for active scans before
those checks pass.

Disconnect in Settings removes the local encrypted OAuth record. To revoke the grant
at Simular as well, use [Box Access](https://box.simular.ai/access). Box can hibernate
when idle, so it is an optional on-demand resource rather than the always-on host.

## Encrypted off-server backups

Install Restic on the VPS and configure an off-server repository such as an SFTP
backup host or a compatible object-storage repository. Set `RESTIC_REPOSITORY` and
`RESTIC_PASSWORD_FILE` in `.env.production`; keep the password file outside the
repository with mode 600. Initialize the repository once:

```sh
sudo install -d -m 700 /etc/open-kritt
sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/open-kritt/restic-password'
```

Set `RESTIC_PASSWORD_FILE=/etc/open-kritt/restic-password`. Copy the environment
template's `RESTIC_REPOSITORY` line into `.env.production` and set it to your off-server
destination. Then initialize and verify the repository:

```sh
sudo env RESTIC_REPOSITORY='sftp:backup-user@backup-host:/srv/backups/open-kritt' \
  RESTIC_PASSWORD_FILE=/etc/open-kritt/restic-password restic init
sudo env RESTIC_REPOSITORY='sftp:backup-user@backup-host:/srv/backups/open-kritt' \
  RESTIC_PASSWORD_FILE=/etc/open-kritt/restic-password restic snapshots
```

Install the provided systemd timer:

```sh
sudo install -m 644 deploy/ionos/open-kritt-backup.service /etc/systemd/system/
sudo install -m 644 deploy/ionos/open-kritt-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now open-kritt-backup.timer
sudo systemctl start open-kritt-backup.service
sudo systemctl status open-kritt-backup.service
```

The backup streams a PostgreSQL logical dump directly into Restic, then backs up
engine evidence, mailbox and provider secrets, Box OAuth state, provider login homes,
local repositories, and `.env.production`. Restic encrypts the snapshots before
upload. The retention policy keeps 7 daily, 4 weekly, and 12 monthly snapshots.
Keep the Restic password file and `.env.production`/vault key recoverable in a
separate secure location; losing either can make backups or Box tokens unrecoverable.

### Restore drill

Run a restore into an empty directory and check that the database dump and engine
data are present before touching the production stack:

```sh
sudo bash ./scripts/ionos-restore.sh /var/tmp/open-kritt-restore
```

The directory contains `open-kritt-postgres.dump` and restored host paths below
`opt/open-kritt/`. On a recovery host, restore `.env.production` and the data
directories first, set mode 600 on the environment file, then start the stack with
the production compose file. Import the database dump into the empty PostgreSQL
database with:

```sh
docker compose --env-file .env.production -f deploy/ionos/docker-compose.production.yml \
  exec -T db sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < /var/tmp/open-kritt-restore/open-kritt-postgres.dump
```

Verify scan history, artifacts, mailbox connectivity, Box health, and resume behavior
before directing users back to the recovered VPS. Do a restore drill after changing
the backup destination, encryption password, or PostgreSQL major version.

## Operations

```sh
# Follow logs
docker compose --env-file .env.production -f deploy/ionos/docker-compose.production.yml logs -f

# Restart after a host reboot or deploy
docker compose --env-file .env.production -f deploy/ionos/docker-compose.production.yml up -d

# Inspect free disk; new scan containers pause below 20 GiB free
df -h /opt/open-kritt

# Check the daily backup timer
systemctl list-timers open-kritt-backup.timer
```

All production service containers use `restart: unless-stopped`. This gives process
and VPS-reboot recovery on one server; it is not multi-node high availability.
