# Cloudflare and Tunnel Routing for Hosted MCP

`encrypp.com` (website + static guide) and `mcp.encrypp.com` (planned canonical
hosted MCP agent endpoint) terminate HTTPS at Cloudflare. Traffic intended for
the Oracle MCP VM arrives exclusively through a **Cloudflare Tunnel** pointing to
`http://api:8080`.

## Public Ingress Surface

| Hostname | Path(s) | Destination | Notes |
|---|---|---|---|
| `encrypp.com` | `/`, `/mcp`, `/mcp/`, `/index.html`, `/demo/*`, `/fonts/*`, `/PRIVACY.md` | **Cloudflare Pages (static site)** | Human-readable Connect MCP guide lives at `https://encrypp.com/mcp`. Never proxy `/mcp` on `encrypp.com` to Oracle. |
| `mcp.encrypp.com` *(target endpoint, pending DNS/Tunnel setup)* | `/mcp`, `/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp`, `/oauth/config`, `/oauth/consent`, `/auth/callback`, `/auth-ui/*` | **Oracle Tunnel -> `http://api:8080`** | Canonical MCP protocol endpoint (`https://mcp.encrypp.com/mcp`) and RFC 9728 discovery. |
| `encrypp.com` *(current + migration compatibility)* | `/api/mcp`, `/.well-known/oauth-protected-resource/api/mcp`, `/oauth/consent`, `/oauth/config`, `/auth/callback`, `/auth-ui/*`, `/desktop/*`, `/github/*`, `/research/*`, `/account/*`, `/webhooks/github` | **Oracle Tunnel -> `http://api:8080`** | Temporary compatibility path for existing `/api/mcp` clients plus consent UI (`https://encrypp.com/oauth/consent`) and browser/bridge APIs. |

## Services That Must Never Be Exposed

Keep these strictly on internal Docker networks with **zero** Cloudflare Tunnel
routes and no published host ports:

- `db` (PostgreSQL operational database, network `data`)
- `research-db` and `research-ingest` (`research_data` / `researchnet`)
- `fetcher` (`fetchnet` / `github_egress`)
- `analyzer` (`scannet` — offline)
- `worker` (`data`, `fetchnet`, `scannet`, `researchnet`)
- `GET /metrics` (loopback or bearer-token `METRICS_TOKEN_FILE` only—never add a public route)
- `admin` CLI container and release signer (`../oss-build/`, separate VM)

## Zero Trust / Cloudflare Access Rule

Do **not** place interactive Cloudflare Access login in front of normal MCP
OAuth endpoints (`/mcp`, `/api/mcp`, `/.well-known/oauth-protected-resource*`,
`/oauth/*`, `/auth/callback`). MCP clients perform standards-based OAuth 2.1
directly against Supabase; interactive Cloudflare Access prompts break MCP
client discovery and token exchange unless verified compatible.

The test Pages Function in `frontend/oss-download-host/functions/[[path]].js`
is strictly for `encrypp-test.pages.dev` testing only (it returns `503` unless
explicitly enabled there and rejects `encrypp.com` / `oss.encrypp.com`).
