# Desktop scanner bridge

The human-readable Connect MCP guide is `https://encrypp.com/mcp`. Desktop AI
clients connect to the hosted MCP protocol endpoint (`https://encrypp.com/api/mcp`
currently, migrating to `https://mcp.encrypp.com/mcp`). The installed Go scanner
runs locally and makes outbound HTTPS requests to the server. No local MCP
listener or inbound firewall port is needed.

## Server setup

1. Apply `db/migrations/003_desktop_bridge.sql` to an existing MCP database.
   Fresh databases include the schema in `db/init/10-schema.sql`.
2. Set `MCP_DESKTOP_CLIENT_IDS` to the comma-separated Supabase OAuth client IDs
   registered for approved desktop AI clients. The allowlist is empty by
   default, so pairing and local scan tools fail closed.
3. Use Supabase Google or GitHub sign-in. The first verified OAuth login creates
   an active MCP account automatically. No subscription is required for
   standard MCP tools.

## Flow

1. An approved desktop AI client calls `pair_desktop`; the server returns a
   one-use code valid for ten minutes.
2. The user passes the code to the installed scanner. The scanner claims it at
   `POST /desktop/pair/claim` and keeps the returned device token in memory for
   this session. The token expires after 24 hours, and restarting the scanner
   requires a new pair code. There is no self-service device revocation yet.
3. The scanner registers opaque folder IDs at `POST /desktop/folders`, then
   polls `GET /desktop/jobs` using its device token. It never registers paths.
4. The AI client calls `start_local_scan(folder_id)`. The scanner checks its
   local folder allowlist, previews the reduced report, and requires the user's
   approval for each scan. The `--share-results` flag enables this workflow
   for the current scanner session; it does not approve individual jobs.
   Approved reports go to
   `POST /desktop/jobs/{scan_id}/complete`.
   If the scan fails or sharing is declined, it sends a bounded reason code to
   `POST /desktop/jobs/{scan_id}/fail`; no report is uploaded.
5. The desktop AI client uses `get_scan`, `list_findings`, and
   `coverage_report` on the hosted MCP endpoint. Desktop source code stays
   local and is analyzed locally; only reduced findings you explicitly approve
   are sent to Encrypp on Oracle (retained up to seven days) and may be
   returned to your connected AI provider. Source bytes, scanner context, and
   absolute paths are excluded from stored results.

Browser OAuth client IDs cannot call `pair_desktop` or `start_local_scan`, and
desktop scan results are hidden from them. An OAuth client ID is a policy
identifier, not proof of the physical device; pairing and local consent are
the additional controls. Local folder scans execute on the user's installed
scanner and do **not** consume the hosted daily quota (`MAX_PER_ACCOUNT_DAILY_SCANS`),
which applies only to server-executed hosted scans. Pending desktop jobs remain
bounded per account (`MAX_PER_ACCOUNT_PENDING`), paired with online checks,
tool call rate limiting, and bounded upload payload caps. Browser-based scans
use the hosted GitHub path and still require separate repository authorization.
