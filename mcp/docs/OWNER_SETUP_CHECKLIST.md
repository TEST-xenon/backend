# Owner Setup Checklist (Secrets & External Configuration)

The hosted MCP code is implemented with fail-closed defaults. Hosted GitHub
scanning and proprietary rules remain disabled until the external setup and
live validation below are complete. Passing mock and local Docker tests does
not establish production readiness.

## 1. Host & Trust Boundary
- [ ] Provision a dedicated Linux VM/host for `encrypp-mcp-prod` **physically separate** from the release signer host.
- [ ] Configure outbound egress firewall on the `github_egress` Docker network allowing HTTPS (`443`) only to GitHub's published meta IP ranges and explicitly blocking RFC1918, loopback, link-local, and cloud metadata (`169.254.169.254`).
- [ ] Place Cloudflare Tunnel (without interactive Access login on MCP OAuth routes) in front of `api:8080` per `docs/CLOUDFLARE_ROUTING.md`, and set `MCP_ALLOWED_HOST`, `MCP_RESOURCE_URL`, and optional `MCP_COMPAT_HOSTS` / `MCP_COMPAT_RESOURCE_URL`.
- [ ] Copy `.env.production.example` to `.env.production` (do NOT commit secrets). Note that the current Compose stack separates `api`, `worker`, `fetcher`, and `analyzer`, while `fetcher` and `analyzer` still share `checkout:/work`; treat this as process/stage separation rather than per-job VM isolation, and keep `GITHUB_FETCH_ENABLED=false` until host isolation + egress firewalling are verified.

## 2. Database Secrets & Migrations
- [ ] Generate strong random passwords into private host secret files (defaults in `compose.production.yml`: `/etc/encrypp/secrets/db_postgres_password`, `/etc/encrypp/secrets/db_api_password`, `/etc/encrypp/secrets/db_admin_password`, or override via `DB_*_HOST_FILE` env vars, `chmod 600`).
- [ ] Fresh DB: `db/init/*` runs automatically on first boot.
- [ ] Existing DB: apply `db/migrations/001_hybrid_mcp.sql`, `002_billing_github_privacy.sql`, `003_desktop_bridge.sql`, then `004_research_layer.sql` in order.
- [ ] Private research DB (`research-db`): initialized from `db/research_init/`; generate secret files `research_db_postgres_password`, `research_db_ingest_password`, `research_ingest_token`, and `research_pseudonym_salt` only if enabling `RESEARCH_ENABLED=true`.
- [ ] Schedule `scripts/backup_db.sh` daily (and `scripts/backup_research_db.sh` if `RESEARCH_ENABLED=true`, 7-day retention) and test `scripts/restore_db.sh` on a disposable container.

## 3. Supabase OAuth 2.1, Google and GitHub Sign-In
- [ ] Use a Supabase **project** in the linked organization; record its project URL and `sb_publishable_` key. An organization URL is not the project URL.
- [ ] Enable asymmetric JWT signing (ES256 or RS256). Configure `SUPABASE_PROJECT_URL` and `SUPABASE_PUBLISHABLE_KEY`; keep `MCP_AUTH_MODE=supabase`.
- [ ] Enable Supabase OAuth 2.1 Server, set Site URL to `https://encrypp.com`, and Authorization Path to `/oauth/consent`. The API serves `/oauth/consent` and `/auth/callback` from the bundled consent UI.
- [ ] Create a GitHub **OAuth App for sign-in**. Set its callback to the Supabase provider callback `https://<project-ref>.supabase.co/auth/v1/callback`, then enable the GitHub provider in Supabase Authentication. This is separate from the read-only GitHub App used to scan repositories.
- [ ] Create a Google OAuth Web client with the same Supabase provider callback and enable the Google provider in Supabase Authentication.
- [ ] Add `https://encrypp.com/auth/callback` to Supabase Authentication redirect URLs. Host the consent UI at the same origin as `MCP_RESOURCE_URL`.
- [ ] Verify a first valid Supabase OAuth login creates one active Encrypp account and identity; repeat login resolves to the same account. No paid entitlement or GitHub repository grant is created.
- [ ] Enable dynamic client registration only when the consent UI is live and pilot access is ready; review registered clients and grants. Verify real client behavior.
- [ ] Verify RFC 9728 metadata at `https://mcp.encrypp.com/.well-known/oauth-protected-resource/mcp` (and compatibility `https://encrypp.com/.well-known/oauth-protected-resource/api/mcp`) and Supabase authorization-server discovery, and confirm `https://encrypp.com/mcp` serves the Connect MCP website guide.
- [ ] Follow `docs/SUPABASE_OAUTH_SETUP.md` (including `db/supabase_custom_access_token_hook.sql` before tightening `SUPABASE_AUDIENCE`) for the exact values and optional existing-account migration binding.

## 4. GitHub App (Minimum Read-Only)
- [ ] Public-repository scans can be tested without a GitHub App. Keep
  `GITHUB_FETCH_ENABLED=false` until the fetcher egress controls above are
  verified; then confirm anonymous public access at submission, job start,
  and result read. Private repositories still require the steps below.
- [ ] Register a GitHub App with **repository permissions**: `Contents: Read-only`, `Metadata: Read-only` (no write/admin).
- [ ] Set Callback URL to `https://<host>/github/callback`.
- [ ] Subscribe to webhook events: `installation`, `installation_repositories`, `repository`, `github_app_authorization`.
- [ ] Save GitHub App credentials into private host secret files (defaults: `/etc/encrypp/secrets/github_app_private_key`, `/etc/encrypp/secrets/github_app_client_secret`, `/etc/encrypp/secrets/github_app_webhook_secret`, or override via `GITHUB_APP_*_HOST_FILE`).
- [ ] Generate a 32-byte base64 AES-256 key (`TokenCipher.generate_key_base64()`) into `/etc/encrypp/secrets/github_token_encryption_key` (or `GITHUB_TOKEN_ENCRYPTION_KEY_HOST_FILE`).
- [ ] Only **after** egress firewall verification, set `GITHUB_EGRESS_FIREWALL_VERIFIED=true` and `GITHUB_FETCH_ENABLED=true`.
- [ ] Verify live GitHub App revocation: scan submission, queued job start, individual result reads, and `list_scans` must all stop exposing a revoked private repository. These paths query current GitHub user-installation access; failure to revalidate must deny access.

## 5. Billing (Stripe) — Deferred
- [ ] Keep `BILLING_ENABLED=false` until the team approves this future feature. While false, plans, checkout, portal and Stripe webhook routes return 404. Standard MCP tools remain free regardless of billing state.
- [ ] When approved, create Stripe products/prices and supply them via `PLAN_CATALOG_FILE` or `STRIPE_PRICE_PRO` / `STRIPE_PRICE_TEAM` (review quotas against real benchmarks from `scripts/benchmark.py`).
- [ ] Set `STRIPE_SECRET_KEY_HOST_FILE` and `STRIPE_WEBHOOK_SECRET_HOST_FILE` in `.env.production` to nonempty secret files. The disabled default uses an empty file; startup rejects empty billing secrets when billing is enabled.
- [ ] Point Stripe webhook endpoint to `https://<host>/webhooks/stripe` for events: `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.paid`, `invoice.payment_failed`.
- [ ] Set `BILLING_ENABLED=true` only after the billing flow and webhook handling pass live tests.

## 6. Private Server-Only Gap Finder Rules (Optional)
- [ ] Mount your proprietary versioned JSON rule directory read-only at `GAP_FINDER_RULES_HOST_DIR` (`/run/rules` in `analyzer`).
- [ ] See `docs/GAP_FINDER_RULES.md` for the schema. Keep private rules **out** of the public Go scanner repository.
- [ ] Set `GAP_FINDER_ENABLED=true` once validated.

## 7. Operational Metrics & Alerts
- [ ] Generate a random token in `/etc/encrypp/secrets/metrics_token` (or `METRICS_TOKEN_HOST_FILE`) and configure Prometheus/monitor to scrape `GET /metrics` with `Authorization: Bearer <token>`.
- [ ] Monitor `GET /readyz` for DB/fetcher/analyzer liveness.

## 8. Live Client Matrix Validation
- [ ] Test the hosted HTTPS MCP with desktop AI clients and the installed scanner bridge (`encrypp-inv desktop-connect`), including explicit per-scan report approval.
- [ ] Test browser AI clients with GitHub repository targets only; confirm local-folder tools and desktop reports are denied.
- [ ] Test hosted HTTPS OAuth MCP with real Supabase OAuth + GitHub App installation, revocation, and private repo scan.
