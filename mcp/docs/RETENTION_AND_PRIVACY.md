# Hosted MCP Retention, Deletion, and Privacy Policy (Technical Summary)

## Operational Data Retention (Enforced by `mcp.purge_expired()`)
- **Scan results & metadata (`mcp.scans`, `mcp.scan_results`)**: 7 days from creation (deleted earlier on `delete_scan` or `DELETE /account`).
- **Operational DB backups (`scripts/backup_db.sh`)**: 7-day rolling retention; older `.sql.gz` files are pruned automatically.
- **Unconfirmed research drafts (`mcp.research_drafts`)**: 30 minutes (`expires_at`), or deleted immediately on `DELETE /research/drafts/{id}` or consent withdrawal.
- **Research delivery outbox (`mcp.research_outbox`)**: delivered rows purged after 1 hour (retaining short idempotency window); failed/undelivered rows pruned after 7 days maximum.
- **OAuth states (`mcp.github_oauth_states`)**: 10-minute validity; purged 1 hour after expiry.
- **Webhook idempotency records (`mcp.webhook_events`)**: 30 days.
- **Invitations (`mcp.invites`)**: 30 days after use/expiry.
- **Revoked API keys (`mcp.api_keys`)**: 90 days after revocation.
- **Released/expired usage reservations (`mcp.usage_reservations`)**: 90 days.
- **Optional sealed activity content (`mcp.activity_content`)**: 90 days (never populated by ordinary MCP calls; immediately deleted when consent is withdrawn).
- **Activity metadata & basic feedback (`mcp.activity`, `mcp.feedback`)**: 12 months.

## Private Research Database Retention (Enforced by `research.purge_expired()`)
- Separate isolated PostgreSQL instance (`research-db`) on network `research_data`, accessed exclusively by `research-ingest`. Neither AI clients, scanner, fetcher, nor analyzer connect to `research-db`.
- **`RESEARCH_ENABLED` defaults to `false`** (fail-closed).
- **Lookup events (`research.lookup_events`)**: 90 days (bounded sanitized term <=64 chars, secret-redacted, no arbitrary payloads).
- **Finding-filter aggregates (`research.finding_filter_usage`, `research.finding_filter_receipts`)**: 90 days (counts + normalized filter attributes only; zero repository names, file paths, or source code).
- **Confirmed research submissions (`research.submissions` — scan examples, unverified detection feedback, explicit client-provided conversation examples)**: 180 days from creation, or deleted/withdrawn earlier via `DELETE /research/submissions/{id}`, `POST /research/submissions/{id}/withdraw`, `DELETE /research/data`, or `DELETE /account`.
- **Research consent audit (`research.consents`)**: 12 months (keyed by pseudonymous HMAC `research_actor_id` derived from `RESEARCH_PSEUDONYM_SALT`).
- **Private research DB backups (`scripts/backup_research_db.sh`)**: 7-day rolling retention.

## Zero Source / Prompt Logging & Exact-Payload Review
- `api`, `analyzer`, and `research-ingest` run with `--no-access-log` in production templates, with bounded Docker log rotation (`max-size: 10m`, `max-file: 5`).
- `mcp_api.logging_utils` outputs JSON logs and redacts Bearer tokens, GitHub tokens, Stripe keys, webhook secrets, JWTs, PEM keys, passwords, prompts, and source code fields.
- Ordinary MCP calls never capture AI prompts or final answers; conversation examples exist only when explicitly submitted by a compatible client and confirmed by the user on `/research/review/{draft_id}`.
- Every research submission containing a tool trace, code context, prompt, answer, or repository-derived detail creates a short-lived draft requiring authenticated user inspection of the exact payload (plus separate explicit checkbox approval for optional `code_context`) before entering `research-db`.
- `check_snippet` is ephemeral (`persisted: false`, <=16 KiB, explicit `consent=true` required) and deletes temporary files immediately.
- Local Go CLI `encrypp-inv scan` remains offline/local by default; `encrypp-inv share` is preview-only; for `encrypp-inv desktop-connect --share-results`, desktop source is analyzed locally, while reduced findings you interactively approve are sent to Encrypp on Oracle (omitting source bytes and absolute paths) and may be returned to your connected AI provider.

## Account Deletion & Research Withdrawal (`DELETE /account`, `DELETE /research/data`)
- `DELETE /research/data` removes all pending drafts, pending outbox entries, and all `research-db` records matching the account's pseudonymous `research_actor_id`.
- `DELETE /account` cascades deletion of operational scans, results, OAuth identities, encrypted GitHub tokens, installation/repo grants, billing rows, research drafts, pending outbox items, and queues/executes `delete_actor_data` on `research-ingest`, plus deletes residual `/work/<scan_id>` directories.
