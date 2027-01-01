#!/usr/bin/env sh
# Encrypted-ready PostgreSQL backup script for the separate private research database (7-day retention).
set -eu

BACKUP_DIR="${BACKUP_DIR:-/var/backups/encrypp-research}"
RETENTION_DAYS="${RETENTION_DAYS:-7}"
CONTAINER="${RESEARCH_DB_CONTAINER:-encrypp-mcp-research-db-1}"
DB_NAME="${RESEARCH_DB_NAME:-research}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/research-${STAMP}.sql.gz"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

docker exec "$CONTAINER" pg_dump -U postgres -d "$DB_NAME" --no-owner --no-privileges \
  | gzip -9 > "$OUT_FILE"
chmod 600 "$OUT_FILE"

# Enforce 7-day rolling backup retention policy.
find "$BACKUP_DIR" -name 'research-*.sql.gz' -type f -mtime "+${RETENTION_DAYS}" -delete

echo "backup_created=${OUT_FILE}"
