#!/bin/sh
set -eu

if [ -z "${OPEN_KRITT_AUTH_HASH_B64:-}" ]; then
  echo 'OPEN_KRITT_AUTH_HASH_B64 is required.' >&2
  exit 1
fi

OPEN_KRITT_AUTH_HASH="$(printf '%s' "$OPEN_KRITT_AUTH_HASH_B64" | base64 -d)"
case "$OPEN_KRITT_AUTH_HASH" in
  '$2a$'*|'$2b$'*|'$2y$'*) ;;
  *)
    echo 'The decoded Caddy password hash is invalid.' >&2
    exit 1
    ;;
esac

export OPEN_KRITT_AUTH_HASH
unset OPEN_KRITT_AUTH_HASH_B64
exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
