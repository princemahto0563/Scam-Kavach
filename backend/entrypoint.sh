#!/bin/sh
set -eu

DATA_DIR="$(dirname "${SQLITE_DB_PATH:-/app/data/scam_kavach_history.db}")"
mkdir -p "$DATA_DIR"

# Ensure the ephemeral SQLite data directory is owned by appuser before dropping privileges.
if [ "$(id -u)" = "0" ]; then
  chown -R appuser:appuser "$DATA_DIR"
  exec runuser -u appuser -- "$@"
fi

exec "$@"
