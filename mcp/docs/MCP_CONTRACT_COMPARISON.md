# Hosted MCP and Desktop Scanner Bridge

The only MCP server is the hosted HTTPS service at `services/api/mcp_api/app.py`.
Both browser and desktop AI clients connect to that server. For approved
local-folder or paired-device GitHub scans, the installed Go scanner uses the
outbound `desktop-connect` bridge described in `DESKTOP_BRIDGE.md`. The
optional Oracle-hosted GitHub scan path (`start_scan`) remains separately gated
by `GITHUB_FETCH_ENABLED`. The scanner never hosts a local MCP endpoint.

## Transport and authentication

| Component | Transport | Authorization |
|---|---|---|
| Hosted MCP | Streamable HTTP (`POST /mcp` and `/api/mcp` compat) | Supabase Google or GitHub sign-in, account ownership, GitHub grants, and desktop client allowlist for local folder tools |
| Desktop scanner bridge | Outbound HTTPS connection (`GET /desktop/jobs`) with jittered adaptive polling | One-use pairing code (`pair_scanner` / `pair_desktop`), in-memory 24h device token, approved folder IDs / `--accept-github`, and interactive per-scan approval |

The hosted server exposes `lookup_algorithm`, `data_status`,
`start_device_repo_scan`, `start_scan`, `get_scan`, `list_findings`,
`coverage_report`, `list_scans`, `cancel_scan`, `delete_scan`,
`pair_scanner` (alias `pair_desktop`), `list_devices`, and `revoke_device`.
`start_local_scan` and local-folder scan results are available only to
allowlisted desktop OAuth clients; browser clients can pair a scanner
(`--accept-github`) for GitHub-only repository scans without gaining local
folder access. `gap_finder` remains disabled when `GAP_FINDER_ENABLED=false`.

When `start_device_repo_scan` is used, repository cloning and scanning execute
on the paired device using the user's local Git credentials (independent of
`GITHUB_FETCH_ENABLED`). If the scanner is offline, `start_device_repo_scan`
fails closed with `desktop_offline` and never silently falls back to Oracle
workers. Both local-folder and paired-device GitHub scans send bounded reduced
results only after interactive user approval on the scanner CLI. Source files
and absolute paths stay local.

## Compatibility checks still required

Test the hosted transport, OAuth flow, tool discovery, and desktop pairing with
real Claude, Codex, Cursor, and browser clients before claiming support for
each product surface.
