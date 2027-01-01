#!/usr/bin/env bash
# Safe weekly Docker cleanup for Oracle VMs running Encrypp stacks.
# Never prunes volumes (`dbdata`, `research_dbdata`, `pgdata`, `publishstate`).
set -euo pipefail

MIN_AGE="${PRUNE_MIN_AGE:-168h}"

echo "[$(date -u +%FT%TZ)] Pruning stopped containers..."
docker container prune -f

echo "[$(date -u +%FT%TZ)] Pruning unused images older than ${MIN_AGE}..."
docker image prune -af --filter "until=${MIN_AGE}"

echo "[$(date -u +%FT%TZ)] Pruning BuildKit cache older than ${MIN_AGE}..."
docker builder prune -af --filter "until=${MIN_AGE}"

if command -v journalctl >/dev/null 2>&1; then
  echo "[$(date -u +%FT%TZ)] Vacuuming systemd journal logs older than 14 days..."
  journalctl --vacuum-time=14d >/dev/null 2>&1 || true
fi

USAGE_PCT="$(df -P / | awk 'NR==2 {gsub("%", "", $5); print $5}')"
echo "[$(date -u +%FT%TZ)] Root filesystem usage: ${USAGE_PCT}%"
if [ "${USAGE_PCT}" -ge 80 ]; then
  echo "WARNING: Disk usage is at ${USAGE_PCT}% (>=80%); inspect large volumes or snapshots." >&2
fi
