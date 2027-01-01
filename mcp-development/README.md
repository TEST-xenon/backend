# Encrypp MCP Development Stack

Local Docker Compose environment, sample corpus, demo, and verification
scripts for **Encrypp developers only**.

> **Important:** This localhost stack (`127.0.0.1:8090`) is strictly for
> internal development and testing. It is **not** a customer local MCP product.
> Customer-facing MCP always runs on hosted Encrypp infrastructure, and desktop
> local folder scans run through the installed scanner's outbound desktop bridge.

## Prerequisites

- Docker Desktop (or Docker Engine + Compose v2)
- Python virtual environment at `..\.venv`
- Go toolchain (to build the Linux `amd64` scanner binary via `../mcp/scripts/get-scanner.py`)

## Setup and start

Run all commands from `backend/mcp-development/`:

```powershell
..\.venv\Scripts\python.exe scripts\make-secrets.py
..\.venv\Scripts\python.exe scripts\copy-samples.py
..\.venv\Scripts\python.exe ..\mcp\scripts\get-scanner.py
docker compose -f compose.yml up -d --build
```

- `secrets/` holds generated disposable local passwords and `local_invite` (ignored by Git).
- `samples/` holds copies of first-party sample projects without labels (ignored by Git).
- `db/init/40-local-invite.sh` seeds the one-time local invitation into Postgres on first DB init.
- `compose.yml` builds the production MCP services from `../mcp` and exposes `local-proxy` on `127.0.0.1:8090` using `MCP_AUTH_MODE=invite_key`.
- Copy `.env.example` to `.env` if you want to override local defaults.

## Demo and verification scripts

After the stack is healthy:

```powershell
..\.venv\Scripts\python.exe scripts\demo.py
..\.venv\Scripts\python.exe scripts\verify-accounts.py
..\.venv\Scripts\python.exe scripts\verify-samples.py
..\.venv\Scripts\python.exe scripts\verify-recovery.py
```

To test an anonymous public GitHub scan through the same Docker services,
use the development-only override. It enables GitHub egress only for the
fetcher; it is not a production egress firewall configuration:

```powershell
docker compose -f compose.yml -f compose.public-test.yml up -d --build
..\.venv\Scripts\python.exe scripts\verify-public.py
```

The script scans `FiloSottile/age` by default, retrieves findings and coverage,
and confirms that an unavailable repository is rejected. Pass a different
public `https://github.com/<owner>/<repo>` URL as its first argument if needed.
Both `/api/mcp` (primary protocol endpoint) and `/mcp` (compatibility alias on
the API gateway) are routed on localhost; static hosting keeps `/mcp` as the
user-facing Connect MCP page.

To enable the private research layer in local development, copy `.env.example`
to `.env`, set `RESEARCH_ENABLED=true`, and recreate `api` (the disposable
research DB secrets and `research-ingest` container are included in
`compose.yml`).

## Optional Cloudflare Pages test route

The website's test-only Pages Function lives in
`../../frontend/oss-download-host/functions/[[path]].js`. It is disabled until
`MCP_TEST_PROXY_ENABLED=true` and `MCP_TEST_UPSTREAM_ORIGIN` are set on the
**encrypp-test Pages project**. The site and production MCP configuration are
untouched. See `../../frontend/oss-download-host/TEST_MCP_PAGES.md` for the
owner's Cloudflare steps. The test tunnel container is started only when
`compose.pages-test.yml` is explicitly included:

```powershell
Copy-Item .env.pages-test.example .env.pages-test
# Edit MCP_TEST_ORIGIN_HOST in .env.pages-test to the public tunnel hostname.
# Put the Cloudflare tunnel token in ignored secrets/cloudflare_tunnel_token.
docker compose --env-file .env.pages-test -f compose.yml -f compose.public-test.yml -f compose.pages-test.yml up -d --build
```

The tunnel's published application service must be `http://api:8080`.
Keep the tunnel hostname separate from `encrypp-test.pages.dev`. Do not enable
the Pages proxy until its origin responds and the Pages Function is deployed.

### Temporary Quick Tunnel smoke test

When no domain is available for a named tunnel, `compose.quick-test.yml` can
exercise the hosted test Pages route through a random `trycloudflare.com` URL.
This is development-only: the URL changes when `quick-tunnel` restarts, there
is no uptime guarantee, and Cloudflare Quick Tunnels do not support SSE. The
test edge gate requires a random credential on every request, so the raw
tunnel URL cannot call MCP tools without the encrypted Pages bindings.

From this directory, create `secrets/pages_client_id` and
`secrets/pages_client_secret` with independent 48-byte or longer random values.
Keep them out of Git. Set `MCP_TEST_ORIGIN_HOST=pending.trycloudflare.com` in an
ignored `.env.quick-test`, then run:

```powershell
docker compose --env-file .env.quick-test -f compose.yml -f compose.public-test.yml -f compose.quick-test.yml up -d --build
docker logs encrypp-mcp-dev-quick-tunnel-1
```

Copy only the generated hostname into `.env.quick-test`, then recreate just
the API with `docker compose --env-file .env.quick-test -f compose.yml -f
compose.public-test.yml -f compose.quick-test.yml up -d --no-deps api`.
Run `scripts/configure-pages-quick-test.py` with the full Quick Tunnel HTTPS
origin to set encrypted bindings on **encrypp-test** only, then redeploy that
Pages project. The script never prints credential values. After a tunnel
restart, repeat the hostname, API, binding, and deployment steps. Disable
`MCP_TEST_PROXY_ENABLED` on the Pages project when ending the test.

An unauthenticated `https://encrypp-test.pages.dev/mcp` request should return
the API's 401; the raw Quick Tunnel URL should return 403. An authenticated
MCP public-repository scan can be tested with `scripts/verify-public.py
https://github.com/FiloSottile/age https://encrypp-test.pages.dev/mcp`.

The temporary route currently runs in `invite_key` mode. To test Supabase
OAuth, create a short-lived Supabase Management API token scoped to project
`umbcevvtuwgmmwvpoeiw` with Auth config read/write and project admin write
permissions. Save it only to ignored `secrets/supabase_management_token`.
`scripts/configure-supabase-test-auth.py` previews the exact Site URL and
redirect-list change; add `--apply` to make it. The script preserves the
production callback. The existing Codex Supabase MCP connection is read-only
and does not expose an Auth configuration tool. The shared Site URL change
affects consent flows for other clients until restored.

To mint an additional disposable invitation:

```powershell
docker compose -f compose.yml --profile admin run --rm admin python /app/admin.py invite "dev tester"
```

## 1,000-user load & atomic admission harness

`compose.load-test.yml`, `scripts/disposable-idp.py`, and
`scripts/load-test-1000.py` run a local-only multi-user load, atomic burst,
and local-scan boundary benchmark on `127.0.0.1:18090` using a simulated
disposable RS256 JWKS server (zero real Supabase or GitHub credentials,
`GITHUB_FETCH_ENABLED=false`). This tests the Docker MCP protocol endpoint
(`/mcp` and `/api/mcp`), never the static `encrypp.com/mcp` guide page.

```powershell
..\.venv\Scripts\python.exe scripts\load-test-1000.py --prepare-jwks
docker compose -p mcp-load-test -f compose.yml -f compose.load-test.yml up -d --build --wait
..\.venv\Scripts\python.exe scripts\load-test-1000.py --project mcp-load-test
..\.venv\Scripts\python.exe scripts\load-test-idle-devices.py --project mcp-load-test
docker compose -p mcp-load-test -f compose.yml -f compose.load-test.yml down -v
```

## Cleanup

Stop containers and remove the local Postgres volume:

```powershell
docker compose -f compose.yml down -v
```
