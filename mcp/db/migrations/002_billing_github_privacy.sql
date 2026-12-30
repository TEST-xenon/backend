-- Idempotent migration 002: GitHub OAuth state/tokens, webhooks, Stripe billing, credits, retry backoff.
-- Safe to run multiple times as postgres or mcp_owner after 001_hybrid_mcp.sql.

SET ROLE mcp_owner;

ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS next_retry_at timestamptz;
CREATE INDEX IF NOT EXISTS scans_retry ON mcp.scans (next_retry_at) WHERE status = 'queued' AND next_retry_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS mcp.github_oauth_states (
    state_hash    text PRIMARY KEY,
    account_id    uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    code_verifier text NOT NULL,
    return_to     text,
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS github_oauth_states_account ON mcp.github_oauth_states (account_id, expires_at);

CREATE TABLE IF NOT EXISTS mcp.github_user_tokens (
    account_id               uuid PRIMARY KEY REFERENCES mcp.accounts ON DELETE CASCADE,
    github_user_id           bigint,
    github_login             text,
    encrypted_access_token   bytea NOT NULL,
    encrypted_refresh_token  bytea,
    access_token_expires_at  timestamptz,
    refresh_token_expires_at timestamptz,
    scopes                   text NOT NULL DEFAULT '',
    updated_at               timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mcp.webhook_events (
    provider     text NOT NULL CHECK (provider IN ('github', 'stripe')),
    event_id     text NOT NULL,
    event_type   text NOT NULL,
    processed_at timestamptz NOT NULL DEFAULT now(),
    outcome      text NOT NULL DEFAULT 'processed',
    PRIMARY KEY (provider, event_id)
);
CREATE INDEX IF NOT EXISTS webhook_events_processed ON mcp.webhook_events (processed_at);

CREATE TABLE IF NOT EXISTS mcp.billing_customers (
    account_id  uuid PRIMARY KEY REFERENCES mcp.accounts ON DELETE CASCADE,
    provider    text NOT NULL CHECK (provider IN ('stripe', 'manual')),
    customer_id text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, customer_id)
);

CREATE TABLE IF NOT EXISTS mcp.billing_subscriptions (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id           uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    provider             text NOT NULL CHECK (provider IN ('stripe', 'manual')),
    subscription_id      text NOT NULL,
    plan_code            text NOT NULL,
    status               text NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled', 'expired', 'incomplete')),
    period_start         timestamptz,
    period_end           timestamptz,
    cancel_at_period_end boolean NOT NULL DEFAULT false,
    updated_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, subscription_id)
);
CREATE INDEX IF NOT EXISTS billing_subscriptions_account ON mcp.billing_subscriptions (account_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS mcp.credit_ledger (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    delta           integer NOT NULL CHECK (delta <> 0),
    kind            text NOT NULL CHECK (kind IN ('grant', 'reserve', 'settle', 'refund', 'expire')),
    idempotency_key text NOT NULL UNIQUE,
    reference_id    text,
    note            text,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS credit_ledger_account ON mcp.credit_ledger (account_id, created_at DESC);

CREATE OR REPLACE FUNCTION mcp.purge_expired() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    DELETE FROM mcp.scans WHERE expires_at < now();
    DELETE FROM mcp.invites WHERE coalesce(used_at, expires_at) < now() - interval '30 days';
    DELETE FROM mcp.api_keys WHERE revoked_at < now() - interval '90 days';
    DELETE FROM mcp.activity WHERE at < now() - interval '12 months';
    DELETE FROM mcp.activity_content WHERE expires_at < now();
    DELETE FROM mcp.feedback WHERE at < now() - interval '12 months';
    DELETE FROM mcp.usage_reservations WHERE status IN ('released', 'expired') AND updated_at < now() - interval '90 days';
    DELETE FROM mcp.github_oauth_states WHERE expires_at < now() - interval '1 hour';
    DELETE FROM mcp.webhook_events WHERE processed_at < now() - interval '30 days';
$$;

CREATE OR REPLACE FUNCTION mcp.upsert_entitlement(
    p_account_id uuid,
    p_plan_code text,
    p_status text,
    p_provider text,
    p_external_ref text,
    p_max_scans_per_day integer,
    p_max_concurrent_scans integer,
    p_max_queued_scans integer,
    p_max_repo_mb integer,
    p_max_scan_seconds integer,
    p_allow_github_public boolean,
    p_allow_github_private boolean,
    p_allow_gap_finder boolean,
    p_period_start timestamptz,
    p_period_end timestamptz
) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    INSERT INTO mcp.entitlements (
        account_id, plan_code, status, provider, external_ref,
        max_scans_per_day, max_concurrent_scans, max_queued_scans,
        max_repo_mb, max_scan_seconds,
        allow_github_public, allow_github_private, allow_gap_finder,
        period_start, period_end, updated_at
    ) VALUES (
        p_account_id, p_plan_code, p_status, p_provider, p_external_ref,
        p_max_scans_per_day, p_max_concurrent_scans, p_max_queued_scans,
        p_max_repo_mb, p_max_scan_seconds,
        p_allow_github_public, p_allow_github_private, p_allow_gap_finder,
        coalesce(p_period_start, now()), p_period_end, now()
    )
    ON CONFLICT (account_id) DO UPDATE SET
        plan_code = EXCLUDED.plan_code,
        status = EXCLUDED.status,
        provider = EXCLUDED.provider,
        external_ref = EXCLUDED.external_ref,
        max_scans_per_day = EXCLUDED.max_scans_per_day,
        max_concurrent_scans = EXCLUDED.max_concurrent_scans,
        max_queued_scans = EXCLUDED.max_queued_scans,
        max_repo_mb = EXCLUDED.max_repo_mb,
        max_scan_seconds = EXCLUDED.max_scan_seconds,
        allow_github_public = EXCLUDED.allow_github_public,
        allow_github_private = EXCLUDED.allow_github_private,
        allow_gap_finder = EXCLUDED.allow_gap_finder,
        period_start = EXCLUDED.period_start,
        period_end = EXCLUDED.period_end,
        updated_at = now();
$$;

REVOKE ALL ON FUNCTION mcp.purge_expired() FROM PUBLIC;
REVOKE ALL ON FUNCTION mcp.upsert_entitlement(uuid,text,text,text,text,integer,integer,integer,integer,integer,boolean,boolean,boolean,timestamptz,timestamptz) FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.github_oauth_states, mcp.github_user_tokens TO api_app;
GRANT SELECT, INSERT ON mcp.webhook_events, mcp.credit_ledger TO api_app;
GRANT SELECT, INSERT, UPDATE ON mcp.billing_customers, mcp.billing_subscriptions TO api_app;
GRANT SELECT (id) ON mcp.feedback TO api_app;
GRANT EXECUTE ON FUNCTION mcp.purge_expired() TO api_app;
GRANT EXECUTE ON FUNCTION mcp.upsert_entitlement(uuid,text,text,text,text,integer,integer,integer,integer,integer,boolean,boolean,boolean,timestamptz,timestamptz) TO api_app;

GRANT SELECT ON mcp.webhook_events, mcp.billing_customers, mcp.billing_subscriptions, mcp.credit_ledger TO admin_app;

RESET ROLE;
