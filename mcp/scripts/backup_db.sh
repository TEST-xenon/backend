#!/usr/bin/env sh
# Encrypted-ready PostgreSQL backup script with 7-day retention pruning.
# Run on the MCP database host only (never on the release signer host).
set -eu

BACKUP_DIR="${BACKUP_DIR:-/var/backups/encrypp-mcp}"
RETENTION_DAYS="${RETENTION_DAYS:-7}"
CONTAINER="${DB_CONTAINER:-encrypp-mcp-db-1}"
DB_NAME="${DB_NAME:-mcp}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/mcp-${STAMP}.sql.gz"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

docker exec "$CONTAINER" pg_dump -U postgres -d "$DB_NAME" --no-owner --no-privileges \
  | gzip -9 > "$OUT_FILE"
chmod 600 "$OUT_FILE"

# Enforce 7-day backup retention policy.
find "$BACKUP_DIR" -name 'mcp-*.sql.gz' -type f -mtime "+${RETENTION_DAYS}" -delete

echo "backup_created=${OUT_FILE}"
