#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/.env.production"
COMPOSE_FILE="$ROOT/deploy/ionos/docker-compose.production.yml"

if [[ ! -s "$ENV_FILE" ]]; then
  printf 'Missing %s. Copy deploy/ionos/env.production.example and fill in the required values.\n' "$ENV_FILE" >&2
  exit 1
fi
if grep -Eq 'REPLACE_WITH|example\.com' "$ENV_FILE"; then
  printf 'Replace all sample values in .env.production before deployment.\n' >&2
  exit 1
fi
if ! grep -Eq '^POSTGRES_PASSWORD=[[:xdigit:]]{64}$' "$ENV_FILE"; then
  printf 'POSTGRES_PASSWORD must be a 64-character hex value.\n' >&2
  exit 1
fi
if ! grep -Eq '^OPEN_KRITT_BOX_VAULT_KEY=[[:xdigit:]]{64}$' "$ENV_FILE"; then
  printf 'OPEN_KRITT_BOX_VAULT_KEY must be a different 64-character hex value.\n' >&2
  exit 1
fi
if ! grep -Eq '^OPEN_KRITT_AUTH_HASH_B64=[A-Za-z0-9+/]+={0,2}$' "$ENV_FILE"; then
  printf 'OPEN_KRITT_AUTH_HASH_B64 must contain the base64-encoded Caddy password hash.\n' >&2
  exit 1
fi
if [[ "$(stat -c '%a' "$ENV_FILE")" != 600 ]]; then
  printf '.env.production must have mode 600; run chmod 600 .env.production.\n' >&2
  exit 1
fi

mkdir -p \
  "$ROOT/.data/postgres" \
  "$ROOT/.data/engine/credentials" \
  "$ROOT/.data/engine/executor-auth" \
  "$ROOT/.data/codex" \
  "$ROOT/.data/codex-accounts" \
  "$ROOT/.data/codex-home-source" \
  "$ROOT/.data/claude" \
  "$ROOT/local_repos"
chmod 700 "$ROOT/.data" "$ROOT/.data/engine" "$ROOT/.data/engine/credentials" "$ROOT/.data/engine/executor-auth"
chown 70:70 "$ROOT/.data/postgres"

docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" config --quiet
printf 'IONOS production configuration is valid. Data directories are ready.\n'
