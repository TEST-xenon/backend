# Hosted MCP Retention, Deletion, and Privacy Policy (Technical Summary)

## Data Retention Schedule (Enforced by `mcp.purge_expired()`)
- **Scan results & metadata (`mcp.scans`, `mcp.scan_results`)**: 7 days from creation (deleted earlier on `delete_scan` or `DELETE /account`).
- **Database backups (`scripts/backup_db.sh`)**: 7-day rolling retention; older `.sql.gz` files are pruned automatically.
- **OAuth states (`mcp.github_oauth_states`)**: 10-minute validity; purged 1 hour after expiry.
- **Webhook idempotency records (`mcp.webhook_events`)**: 30 days.
- **Invitations (`mcp.invites`)**: 30 days after use/expiry.
- **Revoked API keys (`mcp.api_keys`)**: 90 days after revocation.
- **Released/expired usage reservations (`mcp.usage_reservations`)**: 90 days.
- **Optional sealed activity content (`mcp.activity_content`)**: 90 days (only when explicit consent is granted; immediately deleted when consent is withdrawn).
- **Activity metadata & user feedback (`mcp.activity`, `mcp.feedback`)**: 12 months.

## Zero Source / Prompt Logging
- `api` and `analyzer` run with `--no-access-log` in production templates.
- `mcp_api.logging_utils` outputs JSON logs and redacts Bearer tokens, GitHub tokens, Stripe keys, webhook secrets, JWTs, passwords, prompts, and source code fields.
- `check_snippet` is ephemeral (`persisted: false`, <=16 KiB, explicit `consent=true` required) and deletes temporary files immediately.
- Local Go CLI `encrypp-inv share` is preview-only with zero network upload; it omits source, file paths, and function names by default.

## Account Deletion (`DELETE /account`)
- Cascades deletion of scans, results, OAuth identities, encrypted GitHub tokens, installation/repo grants, billing customer/subscription rows, credit ledger, consents, and API keys.
- Calls `mcp.delete_content_of(account_id)` and removes any residual `/work/<scan_id>` directories.
