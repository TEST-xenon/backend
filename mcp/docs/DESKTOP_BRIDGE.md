# Desktop scanner bridge

The human-readable Connect MCP guide is `https://encrypp.com/mcp`. Both browser
and desktop AI clients connect to the hosted MCP protocol endpoint
(`https://encrypp.com/api/mcp` currently, migrating to
`https://mcp.encrypp.com/mcp`). The installed Go scanner runs locally and makes
outbound HTTPS requests to the server. No local MCP listener or inbound
firewall port is needed.

## Server setup

1. Apply `db/migrations/003_desktop_bridge.sql` and
   `db/migrations/005_device_github_jobs.sql` to an existing MCP database. Fresh
   databases include the schema in `db/init/10-schema.sql`.
2. Set `MCP_DESKTOP_CLIENT_IDS` to the comma-separated Supabase OAuth client IDs
   registered for approved desktop AI clients. That allowlist gates local
   folder scanning (`start_local_scan` and folder scan results); it is empty by
   default, so local folder tools fail closed.
3. Use Supabase Google or GitHub sign-in. The first verified OAuth login creates
   an active MCP account automatically. No subscription is required for
   standard MCP tools.

## Two bridge job types

| Bridge mode | Who can call it | Local CLI requirement | What stays local | What Oracle receives |
|---|---|---|---|---|
| **Paired-device GitHub scan (`start_device_repo_scan`)** | Authenticated **browser** and desktop OAuth clients | `--accept-github --share-results` (no `--folder` required) | Repository clone, user's local Git credentials, source bytes, raw Git output | Validated canonical GitHub target, 40-char scanned commit SHA, scanner version, user-approved reduced findings & counts |
| **Local folder scan (`start_local_scan`)** | Allowlisted **desktop** OAuth clients only | `--folder ID=PATH --share-results` | Local filesystem paths, folder contents, source bytes | Opaque `folder_id`, user-approved reduced findings & counts |

Browser clients can call `pair_scanner` (or compatibility alias `pair_desktop`),
`list_devices`, `revoke_device`, and `start_device_repo_scan`, and can read results
for their own device-GitHub scans (`kind='desktop'` with `github_repo` set). Browser
clients can **never** call `start_local_scan`, discover folder IDs, or view
local-folder scan results (`owned_scan` and `list_scans` hide folder jobs).

## Flow

1. An authenticated user's browser or desktop AI client calls `pair_scanner`
   (or `pair_desktop`); the server returns a one-use code valid for ten
   minutes.
2. The user runs `encrypp-inv desktop-connect --pair-code <code> [--folder ID=PATH ...] [--accept-github] --share-results`
   on their machine. The scanner claims the code at `POST /desktop/pair/claim`
   and keeps the returned 24-hour device token **only in memory** (never written
   to a file). Restarting or letting the session expire requires re-pairing.
3. Optional `--folder ID=PATH` entries register opaque folder IDs at
   `POST /desktop/folders` (no local paths leave the machine). Passing
   `--accept-github` lets browser or desktop users pair strictly for GitHub
   jobs without registering any folder.
4. To trigger a GitHub scan on the user's own hardware (independent of Oracle's
   `GITHUB_FETCH_ENABLED` hosted-fetch gate), the agent calls
   `start_device_repo_scan(target, installation_id=..., ref=..., device_id=...)`.
   - When `device_id` is omitted, the server deterministically picks the account's
     sole online unrevoked `--accept-github` device; if zero match it returns
     `desktop_offline` (never silently falling back to Oracle workers), and if
     multiple match it returns `ambiguous_device` so the user can choose.
   - Public targets and private targets (GitHub App + user grant) are authorized
     at submission, revalidated before delivery on `GET /desktop/jobs`, and
     revalidated again on result reads (`get_scan`, `list_findings`,
     `coverage_report`, `list_scans`, research drafts).
   - No GitHub App token, Supabase token, or AI-client token is ever sent to
     the device; the device clones into a temporary directory using `gitscan`
     and the user's local Git credentials, records the 40-char `HEAD` SHA, runs
     the offline scanner, and removes the temporary clone on every exit path.
5. The scanner uses **jittered adaptive polling** (`--poll-interval 3s` active
   after pairing or job activity, backing off up to `--max-idle-interval 45s` ±20%
   jitter when idle, well inside the 2-minute server online window). After
   interactive approval (`y`) of the exact reduced JSON preview, it uploads to
   `POST /desktop/jobs/{scan_id}/complete`; declining (`n`) or canceling sends a
   bounded reason code to `/fail` (or receives HTTP `409` on late completion)
   without uploading any report.

Paired-device scans (`kind='desktop'`) run on the user's hardware, do **not**
consume Oracle worker slots (`acquire_next` excludes `kind='desktop'`), and do
**not** consume hosted `MAX_PER_ACCOUNT_DAILY_SCANS` cloud quota. They remain
bounded by per-account `MAX_PER_ACCOUNT_PENDING`, online device checks, tool rate
limits, and upload payload size caps.
