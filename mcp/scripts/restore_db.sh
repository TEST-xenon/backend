#!/usr/bin/env sh
# Restore PostgreSQL backup into a target MCP database container.
# Refuses to run without explicit backup file path and CONFIRM_RESTORE=yes.
set -eu

BACKUP_FILE="${1:-}"
CONTAINER="${DB_CONTAINER:-encrypp-mcp-db-1}"
DB_NAME="${DB_NAME:-mcp}"

if [ -z "$BACKUP_FILE" ] || [ ! -f "$BACKUP_FILE" ]; then
  echo "Usage: CONFIRM_RESTORE=yes $0 /path/to/mcp-YYYYMMDDTHHMMSSZ.sql.gz" >&2
  exit 2
fi
if [ "${CONFIRM_RESTORE:-}" != "yes" ]; then
  echo "Refusing to restore without CONFIRM_RESTORE=yes" >&2
  exit 2
fi

gzip -dc "$BACKUP_FILE" | docker exec -i "$CONTAINER" psql -U postgres -d "$DB_NAME" -v ON_ERROR_STOP=1
echo "restore_completed=${BACKUP_FILE}"
