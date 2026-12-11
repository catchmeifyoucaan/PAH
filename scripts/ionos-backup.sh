#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${OPEN_KRITT_ENV_FILE:-$ROOT/.env.production}"
COMPOSE_FILE="$ROOT/deploy/ionos/docker-compose.production.yml"

read_env_value() {
  local name="$1"
  sed -n "s/^${name}=//p" "$ENV_FILE" | tail -n 1
}

if [[ -z "${RESTIC_REPOSITORY:-}" ]]; then
  RESTIC_REPOSITORY="$(read_env_value RESTIC_REPOSITORY)"
fi
if [[ -z "${RESTIC_PASSWORD_FILE:-}" ]]; then
  RESTIC_PASSWORD_FILE="$(read_env_value RESTIC_PASSWORD_FILE)"
fi
: "${RESTIC_REPOSITORY:?Set RESTIC_REPOSITORY in .env.production}"
: "${RESTIC_PASSWORD_FILE:?Set RESTIC_PASSWORD_FILE in .env.production}"
[[ -r "$RESTIC_PASSWORD_FILE" ]] || { printf 'Restic password file is not readable.\n' >&2; exit 1; }
export RESTIC_REPOSITORY RESTIC_PASSWORD_FILE

cd "$ROOT"
compose=(docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE")

# Stream the logical database dump directly to Restic. No plaintext dump is
# written to the VPS filesystem.
"${compose[@]}" exec -T db sh -c 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' \
  | restic backup --stdin --stdin-filename open-kritt-postgres.dump --tag open-kritt-postgres

# Restic encrypts these snapshots before data leaves the host. Engine data includes
# durable scan evidence, mailbox secrets, provider credentials, and Box OAuth state.
restic backup \
  --tag open-kritt-host-data \
  "$ROOT/.data/engine" \
  "$ROOT/.data/codex" \
  "$ROOT/.data/codex-accounts" \
  "$ROOT/.data/codex-home-source" \
  "$ROOT/.data/claude" \
  "$ROOT/local_repos" \
  "$ENV_FILE"

restic forget --tag open-kritt-postgres --keep-daily 7 --keep-weekly 4 --keep-monthly 12
restic forget --tag open-kritt-host-data --keep-daily 7 --keep-weekly 4 --keep-monthly 12
restic prune
