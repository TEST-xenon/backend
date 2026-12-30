-- Idempotent upgrade migration for existing Encrypp MCP databases.
-- Brings pre-hybrid sample-only schemas up to the hybrid MCP schema in db/init/.
-- Safe to run multiple times as postgres or mcp_owner.

SET ROLE mcp_owner;

-- 1. Extend mcp.scans with lease, heartbeat, cancellation, GitHub, and metering columns.
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS priority            integer NOT NULL DEFAULT 0;
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS max_attempts        integer NOT NULL DEFAULT 2;
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS lease_owner         text;
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS lease_expires_at    timestamptz;
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS heartbeat_at        timestamptz;
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS cancel_requested_at timestamptz;
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS installation_id     bigint;
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS github_repo         text;
ALTER TABLE mcp.scans ADD COLUMN IF NOT EXISTS reservation_id      uuid;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'scans_max_attempts_check'
           AND conrelid = 'mcp.scans'::regclass
    ) THEN
        ALTER TABLE mcp.scans
            ADD CONSTRAINT scans_max_attempts_check CHECK (max_attempts BETWEEN 1 AND 5);
    END IF;

    -- Replace older status check constraint so 'canceled' is allowed.
    IF EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'scans_status_check'
           AND conrelid = 'mcp.scans'::regclass
    ) THEN
        ALTER TABLE mcp.scans DROP CONSTRAINT scans_status_check;
    END IF;
    ALTER TABLE mcp.scans
        ADD CONSTRAINT scans_status_check
        CHECK (status IN ('queued', 'fetching', 'analyzing', 'done', 'failed', 'canceled', 'deleted'));
END;
$$;

-- Replace older queue index if present.
DROP INDEX IF EXISTS mcp.scans_queue;
CREATE INDEX IF NOT EXISTS scans_queue ON mcp.scans (priority DESC, created_at) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS scans_lease ON mcp.scans (lease_expires_at) WHERE status IN ('fetching', 'analyzing');
CREATE INDEX IF NOT EXISTS scans_account_active ON mcp.scans (account_id) WHERE status IN ('queued', 'fetching', 'analyzing');

-- 2. New identity, GitHub App grant, entitlement, and usage reservation tables.
CREATE TABLE IF NOT EXISTS mcp.identities (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    provider   text NOT NULL CHECK (provider IN ('auth0', 'oauth')),
    issuer     text NOT NULL,
    subject    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);
CREATE INDEX IF NOT EXISTS identities_account ON mcp.identities (account_id);

CREATE TABLE IF NOT EXISTS mcp.github_installations (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id           uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    installation_id      bigint NOT NULL CHECK (installation_id > 0),
    github_account_login text NOT NULL,
    github_account_type  text NOT NULL CHECK (github_account_type IN ('user', 'organization')),
    permissions          jsonb NOT NULL DEFAULT '{}'::jsonb,
    status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
    last_verified_at     timestamptz,
    revoked_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, installation_id)
);
CREATE INDEX IF NOT EXISTS github_installations_account ON mcp.github_installations (account_id, status);

CREATE TABLE IF NOT EXISTS mcp.github_repo_grants (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id       uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    installation_id  bigint NOT NULL CHECK (installation_id > 0),
    owner            text NOT NULL,
    repo             text NOT NULL,
    last_verified_at timestamptz,
    revoked_at       timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, installation_id, owner, repo)
);
CREATE INDEX IF NOT EXISTS github_repo_grants_lookup ON mcp.github_repo_grants (account_id, owner, repo) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS mcp.entitlements (
    account_id           uuid PRIMARY KEY REFERENCES mcp.accounts ON DELETE CASCADE,
    plan_code            text NOT NULL DEFAULT 'hosted_sample',
    status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'past_due', 'canceled', 'expired')),
    provider             text,
    external_ref         text,
    max_scans_per_day    integer NOT NULL DEFAULT 20 CHECK (max_scans_per_day >= 0),
    max_concurrent_scans integer NOT NULL DEFAULT 1 CHECK (max_concurrent_scans >= 0),
    max_queued_scans     integer NOT NULL DEFAULT 2 CHECK (max_queued_scans >= 0),
    max_repo_mb          integer NOT NULL DEFAULT 250 CHECK (max_repo_mb > 0),
    max_scan_seconds     integer NOT NULL DEFAULT 600 CHECK (max_scan_seconds > 0),
    allow_github_public  boolean NOT NULL DEFAULT false,
    allow_github_private boolean NOT NULL DEFAULT false,
    allow_gap_finder     boolean NOT NULL DEFAULT false,
    period_start         timestamptz NOT NULL DEFAULT now(),
    period_end           timestamptz,
    updated_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mcp.usage_reservations (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    scan_id         uuid REFERENCES mcp.scans ON DELETE SET NULL,
    metric          text NOT NULL CHECK (metric IN ('scan_count', 'compute_seconds')),
    reserved_amount integer NOT NULL CHECK (reserved_amount > 0),
    settled_amount  integer CHECK (settled_amount IS NULL OR settled_amount >= 0),
    status          text NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved', 'settled', 'released', 'expired')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS usage_reservations_account_time ON mcp.usage_reservations (account_id, created_at);
CREATE INDEX IF NOT EXISTS usage_reservations_scan ON mcp.usage_reservations (scan_id) WHERE scan_id IS NOT NULL;

-- 3. Update cleanup and lease-reaping functions atomically.
CREATE OR REPLACE FUNCTION mcp.purge_expired() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    DELETE FROM mcp.scans WHERE expires_at < now();
    DELETE FROM mcp.invites WHERE coalesce(used_at, expires_at) < now() - interval '30 days';
    DELETE FROM mcp.api_keys WHERE revoked_at < now() - interval '90 days';
    DELETE FROM mcp.activity WHERE at < now() - interval '12 months';
    DELETE FROM mcp.activity_content WHERE expires_at < now();
    DELETE FROM mcp.feedback WHERE at < now() - interval '12 months';
    DELETE FROM mcp.usage_reservations WHERE status IN ('released', 'expired') AND updated_at < now() - interval '90 days';
$$;

CREATE OR REPLACE FUNCTION mcp.reap_expired_leases() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    reaped integer;
BEGIN
    WITH expired AS (
        UPDATE mcp.scans
           SET status = CASE
                   WHEN cancel_requested_at IS NOT NULL THEN 'canceled'
                   WHEN attempts < max_attempts THEN 'queued'
                   ELSE 'failed'
               END,
               error_code = CASE
                   WHEN cancel_requested_at IS NOT NULL THEN 'canceled'
                   WHEN attempts < max_attempts THEN NULL
                   ELSE 'lease_expired'
               END,
               lease_owner = NULL,
               lease_expires_at = NULL,
               heartbeat_at = NULL,
               finished_at = CASE
                   WHEN cancel_requested_at IS NOT NULL OR attempts >= max_attempts THEN now()
                   ELSE NULL
               END
         WHERE status IN ('fetching', 'analyzing')
           AND lease_expires_at IS NOT NULL
           AND lease_expires_at < now()
        RETURNING id, status, reservation_id
    ),
    released AS (
        UPDATE mcp.usage_reservations r
           SET status = 'released',
               settled_amount = 0,
               updated_at = now()
          FROM expired e
         WHERE r.id = e.reservation_id
           AND r.status = 'reserved'
           AND e.status IN ('failed', 'canceled')
    )
    SELECT count(*) INTO reaped FROM expired;
    RETURN reaped;
END;
$$;

REVOKE ALL ON FUNCTION mcp.purge_expired() FROM PUBLIC;
REVOKE ALL ON FUNCTION mcp.reap_expired_leases() FROM PUBLIC;

-- 4. Least-privilege grants for new tables and functions.
GRANT SELECT, INSERT, DELETE ON mcp.identities TO api_app;
GRANT SELECT, INSERT, UPDATE ON mcp.github_installations, mcp.github_repo_grants TO api_app;
GRANT SELECT ON mcp.entitlements TO api_app;
GRANT SELECT, INSERT, UPDATE ON mcp.usage_reservations TO api_app;
GRANT EXECUTE ON FUNCTION mcp.purge_expired(), mcp.delete_content_of(uuid), mcp.reap_expired_leases() TO api_app;

GRANT SELECT ON mcp.identities, mcp.github_installations, mcp.github_repo_grants, mcp.usage_reservations TO admin_app;
GRANT SELECT, INSERT, UPDATE ON mcp.entitlements TO admin_app;

RESET ROLE;
