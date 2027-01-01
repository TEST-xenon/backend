# Encrypp Hosted MCP

`mcp/` contains the hosted Encrypp MCP application, database schema/migrations,
tests, operational scripts, and production Compose deployment template.

This service always runs on Encrypp infrastructure:
- **Browser agents** connect to hosted MCP to list/pair a user's scanner
  (`pair_scanner` / `pair_desktop`), trigger paired-device GitHub scans
  (`start_device_repo_scan`), or (when enabled) run Oracle-hosted GitHub scans
  (`start_scan`). Browser clients never see local folder IDs or folder results.
- **Desktop agents** connect to hosted MCP; approved local folder scans
  (`start_local_scan`) and paired-device GitHub scans run through the
  installed scanner's outbound desktop bridge (`desktop-connect`, zero local
  STDIO MCP server).
- **Authentication** uses Supabase OAuth 2.1 (Google and GitHub sign-in).
- **Public GitHub repositories** can be scanned without a GitHub App
  installation. Anonymous access is verified at submission, before job delivery
  or hosted fetch, and at result read; scans remain account-scoped.
- **Private GitHub repositories** require dual authorization: both the user and
  the Encrypp GitHub App must have access to the repository (no GitHub App
  tokens are ever sent to paired desktop scanners).

For local developer testing on `127.0.0.1:8090`, use the separate sibling folder
[`../mcp-development/`](../mcp-development/README.md). Production MCP must run
on infrastructure separate from `../oss-build/` (release signing).

## Implementation status

- **Implemented**:
- `https://mcp.encrypp.com/mcp` *(planned canonical endpoint)* and `https://encrypp.com/api/mcp` *(current compatibility endpoint)* are separate from the human-readable guide at `https://encrypp.com/mcp`.
- **Stage/process-separated services:**
  - Hosted MCP HTTP API (`services/api/`: HTTP, auth, queue submission, NO `/work` mount, NO Docker socket).
  - Dedicated scan & outbox worker (`python -m mcp_api.worker`: orchestrates `fetcher` -> `analyzer` without public HTTP ingress).
  - Repository fetcher (`services/fetcher/`: bounded exact-commit shallow git clone + SSRF/path checks).
  - Offline analyzer (`services/analyzer/`: bounded offline scanner subprocesses).
  - Because `fetcher` and `analyzer` still share a bounded tmpfs `checkout:/work` volume inside long-running containers rather than per-job containers/microVMs, this provides process/stage separation—not per-job container isolation—and `GITHUB_FETCH_ENABLED` stays `false` by default.
- **Desktop privacy:** desktop folder source is analyzed locally; only reduced findings you approve are sent to Oracle and may be returned to your AI provider.
- **Capacity bounds vs connected users:** `compose.production.yml` configures `WORKER_COUNT=2`, `MAX_PER_ACCOUNT_ACTIVE=1`, `MAX_PER_ACCOUNT_PENDING=2`, `MAX_TOTAL_PENDING=50`, `MAX_PER_ACCOUNT_DAILY_SCANS=25` (hosted server scans only; local desktop-bridge scans run on the user's machine and do not consume this hosted daily quota), and bounded PostgreSQL pools (`DB_POOL_MAX=24` on `api`, `8` on `worker`) with transaction-safe `pg_advisory_xact_lock` admission. These are configuration bounds, not benchmarked capacity claims, and are separate from the number of connected OAuth users.
  - Supabase OAuth 2.1 JWT verification (`RS256` / `ES256`), JWKS caching, RFC 9728
    Protected Resource Metadata, and automatic account binding (`mcp.identities`).
  - Anonymous public-repository checks and GitHub App dual authorization for
    private repositories (`mcp.github_installations`, `mcp.github_repo_grants`).
    OAuth state/token storage, and installation revalidation.
  - Outbound desktop bridge pairing, job queue, and result upload endpoints.
  - Postgres fair lease queue, heartbeats, expired-lease reaping, and atomic usage reservations.
  - Operational database backup/restore scripts (`scripts/backup_db.sh`, `scripts/restore_db.sh`).
- **Implemented, disabled by configuration (fail-closed, default `false`)**:
  - `GITHUB_FETCH_ENABLED` and `GITHUB_EGRESS_FIREWALL_VERIFIED`: GitHub repository
    fetching stays disabled until host-level outbound egress firewalling is verified.
  - `BILLING_ENABLED`: Stripe checkout, portal, and webhook routes stay hidden (`404`)
    until explicitly enabled with nonempty Stripe secret files.
  - `GAP_FINDER_ENABLED`: Private deterministic gap finder stays disabled until
    owner-supplied rules are mounted at `GAP_FINDER_RULES_HOST_DIR`.
  - `RESEARCH_ENABLED`: Consent-based private research data layer (lookup events,
    finding-filter aggregates, and draft-reviewed scan/feedback/conversation
    submissions routed through an outbox to isolated `research-ingest` -> `research-db`).
- **Requires owner credentials or infrastructure**:
  - Supabase project URL and publishable key (`SUPABASE_PROJECT_URL`, `SUPABASE_PUBLISHABLE_KEY`).
  - GitHub App ID, client ID/secret, private key, webhook secret, and token
    encryption key before enabling private-repository scans.
  - Host secret files (defaults under `/etc/encrypp/secrets/`, configurable via `*_HOST_FILE` env vars).
  - Verified host egress firewall on `fetcher`, TLS reverse proxy for `encrypp.com`, and Stripe credentials if enabling billing.
- **Not implemented / not verified here**:
  - Live production deployment and live third-party browser-client compatibility are not
    verified in this workspace.

## Configuration and secrets

Copy `.env.production.example` to an ignored `.env.production` (or supply values
via your host secrets manager). Never commit real secrets, `.env*` files, or
private keys.

- **Required in production**: `ENCRYPP_ENV=production`, `MCP_ALLOWED_HOST`,
  `MCP_RESOURCE_URL`, `MCP_AUTH_MODE=supabase`, `SUPABASE_PROJECT_URL`,
  `SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_AUDIENCE` (`authenticated` before enabling
  `db/supabase_custom_access_token_hook.sql`, or `https://mcp.encrypp.com/mcp`
  after hook rollout), and host paths for required `*_HOST_FILE` secrets (`DB_POSTGRES_PASSWORD_HOST_FILE`,
  `DB_API_PASSWORD_HOST_FILE`, `DB_ADMIN_PASSWORD_HOST_FILE`,
  `METRICS_TOKEN_HOST_FILE`).
- **Optional / migration**: `MCP_HTTP_PATH`, `MCP_COMPAT_HOSTS`,
  `MCP_COMPAT_RESOURCE_URL`, `SUPABASE_TRANSITION_AUDIENCES`,
  `MCP_DESKTOP_CLIENT_IDS`, `GITHUB_APP_ID`, `GITHUB_APP_CLIENT_ID`,
  `GITHUB_APP_CALLBACK_URL`, `GITHUB_APP_*_HOST_FILE`,
  `GITHUB_TOKEN_ENCRYPTION_KEY_HOST_FILE`, `STRIPE_PRICE_PRO`, `STRIPE_PRICE_TEAM`.
- **Fail-closed flags (default `false`)**: `GITHUB_FETCH_ENABLED`,
  `GITHUB_EGRESS_FIREWALL_VERIFIED`, `GAP_FINDER_ENABLED`, `BILLING_ENABLED`,
  `RESEARCH_ENABLED`. Production startup rejects `MCP_AUTH_MODE=invite_key`.

## Production deployment entry point

1. Build and lock the Linux analyzer binary from the scanner source:
   ```powershell
   uv sync --frozen --all-extras --group dev
   .venv\Scripts\python.exe scripts\get-scanner.py
   ```
   This writes `services/analyzer/bin/scanner` and `scanner.lock`, which are
   verified by SHA-256 during the `analyzer` Docker image build.
2. Validate and start the production stack from `mcp/` (add `--profile research` only if enabling `RESEARCH_ENABLED=true` with populated `RESEARCH_DB_*_HOST_FILE` secrets):
   ```sh
   docker compose -f compose.production.yml --env-file .env.production up -d --build
   ```

## Tests

GitHub runs the MCP source tests from the backend repository's root
`.github/workflows/backend-ci.yml`. The Linux analyzer binary is generated for
Docker builds; its lock hash is checked when the artifact is present.

Run the unit and integration test suite from `mcp/` using its isolated `uv` environment:
```powershell
uv sync --frozen --all-extras --group dev
.venv\Scripts\python.exe -m pytest tests -q
```
