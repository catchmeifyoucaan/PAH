#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/.env.production"
COMPOSE_FILE="$ROOT/deploy/ionos/docker-compose.production.yml"

OPEN_KRITT_VERSION="$(awk 'NR == 1 { print $1 }' "$ROOT/VERSION")"
OPEN_KRITT_BUILD_ID="$(git -C "$ROOT" rev-parse --short HEAD)+$(node "$ROOT/scripts/source-fingerprint.mjs")"
OPEN_KRITT_SCHEMA_VERSION="$(find "$ROOT/database/init" -maxdepth 1 -type f -name '*.sql' -printf '%f\n' | sort | tail -n 1)"
export OPEN_KRITT_VERSION OPEN_KRITT_BUILD_ID OPEN_KRITT_SCHEMA_VERSION

bash "$ROOT/scripts/ionos-prepare.sh"
cd "$ROOT"
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" build
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" --profile image-build build web-runner-image
OPEN_KRITT_BACKEND_IMAGE_DIGEST="$(docker image inspect open-kritt-backend:production --format '{{.Id}}')"
OPEN_KRITT_FRONTEND_IMAGE_DIGEST="$(docker image inspect open-kritt-frontend:production --format '{{.Id}}')"
OPEN_KRITT_ENGINE_IMAGE_DIGEST="$(docker image inspect open-kritt-engine:production --format '{{.Id}}')"
OPEN_KRITT_WEB_RUNNER_IMAGE_DIGEST="$(docker image inspect open-kritt-web-runner:production --format '{{.Id}}')"
OPEN_KRITT_EXECUTOR_IMAGE_DIGEST="$(docker image inspect open-kritt-executor-view:production --format '{{.Id}}')"
export OPEN_KRITT_BACKEND_IMAGE_DIGEST OPEN_KRITT_FRONTEND_IMAGE_DIGEST OPEN_KRITT_ENGINE_IMAGE_DIGEST
export OPEN_KRITT_WEB_RUNNER_IMAGE_DIGEST OPEN_KRITT_EXECUTOR_IMAGE_DIGEST
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --remove-orphans
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" ps
