#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${OPEN_KRITT_ENV_FILE:-$ROOT/.env.production}"

if [[ $# -ne 1 ]]; then
  printf 'Usage: %s /path/to/empty-restore-directory\n' "$0" >&2
  exit 2
fi
TARGET="$1"
if [[ -e "$TARGET" ]] && [[ -n "$(find "$TARGET" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  printf 'Restore target must be empty: %s\n' "$TARGET" >&2
  exit 1
fi
mkdir -p "$TARGET"
chmod 700 "$TARGET"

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

restic restore latest --tag open-kritt-postgres --target "$TARGET"
restic restore latest --tag open-kritt-host-data --target "$TARGET"
