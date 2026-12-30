# Hosted MCP and Desktop Scanner Bridge

The only MCP server is the hosted HTTPS service at `services/api/mcp_api/app.py`.
Desktop agents connect to that server. For approved local folder scans, the
installed Go scanner uses the outbound `desktop-connect` bridge described in
`DESKTOP_BRIDGE.md`. Browser agents can scan authorized GitHub repositories.
The scanner does not host a local MCP endpoint.

## Transport and authentication

| Component | Transport | Authorization |
|---|---|---|
| Hosted MCP | Streamable HTTP (`POST /mcp`) | Supabase Google or GitHub sign-in, account ownership, GitHub grants, and desktop client allowlist for local scan tools |
| Desktop scanner bridge | Outbound connection to hosted service | Explicit local pairing, approved folder IDs, and user-controlled result sharing |

The hosted server exposes `lookup_algorithm`, `data_status`, `start_scan`,
`get_scan`, `list_findings`, `coverage_report`, `list_scans`, `cancel_scan`, and
`delete_scan`. `pair_desktop` and `start_local_scan` are available only to
allowlisted desktop OAuth clients. `gap_finder` remains disabled when
`GAP_FINDER_ENABLED=false`.

Repository scanning through browser clients accepts validated GitHub targets.
The desktop bridge runs local folder scans on the user's machine and sends
bounded findings only when the user enables result sharing. Source files and
absolute paths stay local.

## Compatibility checks still required

Test the hosted transport, OAuth flow, tool discovery, and desktop pairing with
real Claude, Codex, Cursor, and browser clients before claiming support for
each product surface.
