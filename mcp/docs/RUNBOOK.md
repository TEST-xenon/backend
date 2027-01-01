# Hosted MCP Operations Runbook

## Health & Readiness
- **Liveness**: `GET /healthz` returns `{"status": "ok"}`.
- **Readiness**: `GET /readyz` checks DB connectivity and `fetcher /healthz` (plus `analyzer /healthz` when `MCP_EMBEDDED_WORKER=true`; separated `worker` and `analyzer` are monitored via Compose healthchecks) (`200` when ready, `503` otherwise).
- **Metrics**: `GET /metrics` (loopback-only or `Authorization: Bearer <METRICS_TOKEN>`) returns queue depth, expired leases, oldest queued job age, feature flags, `research_outbox` (`pending`, `failed`, `attempts_total`, `failures_total`, `dropped_total`), and JWKS cache health. Contains zero secrets, URLs, accounts, or code.

## Database Migrations
Apply idempotently as `postgres` or `mcp_owner`:
1. `db/migrations/001_hybrid_mcp.sql`
2. `db/migrations/002_billing_github_privacy.sql`
3. `db/migrations/003_desktop_bridge.sql`
4. `db/migrations/004_research_layer.sql`

Initialize the separate private research database (`research-db`) using `db/research_init/`.

## Backup & Restore
- Operational DB backup: `./scripts/backup_db.sh` (stores gzipped `pg_dump` under `/var/backups/encrypp-mcp`, 7-day retention).
- Research DB backup: `./scripts/backup_research_db.sh` (stores gzipped `pg_dump` under `/var/backups/encrypp-research`, 7-day retention).
- Restore (destructive — requires confirmation): `CONFIRM_RESTORE=yes ./scripts/restore_db.sh /path/to/mcp-<stamp>.sql.gz`.

## Incident Response
- **Disable GitHub fetching immediately**: set `GITHUB_FETCH_ENABLED=false` on both `api` and `fetcher` and restart those containers.
- **Revoke a compromised GitHub installation**: disconnect via `DELETE /github/installations/<id>` or GitHub App settings (webhook immediately marks grants revoked).
- **Rotate Supabase signing keys**: `JWKSCache` refreshes on unknown `kid`; Supabase mode caps cached-key staleness at ten minutes. Follow Supabase's standby-key rotation guidance and test live before revoking old keys.
- **Rotate GitHub token encryption key**: update secret file and prompt affected users to re-run `/github/connect`.
- **Stuck workers / expired leases**: workers automatically call `mcp.reap_expired_leases()` every 15s and release reservations for terminal jobs.
