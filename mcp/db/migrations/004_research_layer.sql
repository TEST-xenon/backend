-- Idempotent migration 004: Consent-based research drafts, bounded outbox, and 'research' consent kind.
-- Safe to run multiple times as postgres or mcp_owner after 003_desktop_bridge.sql.

SET ROLE mcp_owner;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'consents_kind_check'
           AND conrelid = 'mcp.consents'::regclass
    ) THEN
        ALTER TABLE mcp.consents DROP CONSTRAINT consents_kind_check;
    END IF;
    ALTER TABLE mcp.consents
        ADD CONSTRAINT consents_kind_check CHECK (kind IN ('terms', 'content', 'research'));
END;
$$;

CREATE TABLE IF NOT EXISTS mcp.research_drafts (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id            uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    submission_type       text NOT NULL CHECK (submission_type IN ('scan_example', 'detection_feedback', 'conversation_example')),
    consent_version       text NOT NULL,
    provenance            text NOT NULL,
    scan_id               uuid REFERENCES mcp.scans ON DELETE CASCADE,
    finding_id            text,
    contains_code_context boolean NOT NULL DEFAULT false,
    contains_repo_detail  boolean NOT NULL DEFAULT false,
    payload               jsonb NOT NULL,
    payload_sha256        text NOT NULL CHECK (length(payload_sha256) = 64),
    status                text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'canceled', 'expired')),
    created_at            timestamptz NOT NULL DEFAULT now(),
    expires_at            timestamptz NOT NULL DEFAULT now() + interval '30 minutes',
    confirmed_at          timestamptz
);
CREATE INDEX IF NOT EXISTS research_drafts_account ON mcp.research_drafts (account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS research_drafts_expires ON mcp.research_drafts (expires_at);

CREATE TABLE IF NOT EXISTS mcp.research_outbox (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    idempotency_key text NOT NULL UNIQUE,
    account_id      uuid REFERENCES mcp.accounts ON DELETE SET NULL,
    event_kind      text NOT NULL CHECK (event_kind IN ('lookup_event', 'finding_filter_aggregate', 'confirmed_submission', 'withdraw_submission', 'delete_actor_data')),
    payload         jsonb NOT NULL,
    status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'failed', 'dropped')),
    attempts        integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts    integer NOT NULL DEFAULT 6 CHECK (max_attempts BETWEEN 1 AND 20),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    delivered_at    timestamptz,
    expires_at      timestamptz NOT NULL DEFAULT now() + interval '7 days'
);
CREATE INDEX IF NOT EXISTS research_outbox_pending ON mcp.research_outbox (next_attempt_at) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS research_outbox_account ON mcp.research_outbox (account_id) WHERE account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS research_outbox_expires ON mcp.research_outbox (expires_at);

CREATE OR REPLACE FUNCTION mcp.purge_expired() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    UPDATE mcp.scans SET status='failed', error_code='desktop_timeout', finished_at=now()
      WHERE kind='desktop' AND status IN ('queued','analyzing')
        AND created_at < now() - interval '2 hours';
    DELETE FROM mcp.scans WHERE expires_at < now();
    DELETE FROM mcp.desktop_devices
      WHERE (token_hash IS NULL AND pair_expires_at < now())
         OR (token_hash IS NOT NULL AND token_expires_at < now() - interval '7 days');
    DELETE FROM mcp.invites WHERE coalesce(used_at, expires_at) < now() - interval '30 days';
    DELETE FROM mcp.api_keys WHERE revoked_at < now() - interval '90 days';
    DELETE FROM mcp.activity WHERE at < now() - interval '12 months';
    DELETE FROM mcp.activity_content WHERE expires_at < now();
    DELETE FROM mcp.feedback WHERE at < now() - interval '12 months';
    DELETE FROM mcp.usage_reservations WHERE status IN ('released', 'expired') AND updated_at < now() - interval '90 days';
    DELETE FROM mcp.github_oauth_states WHERE expires_at < now() - interval '1 hour';
    DELETE FROM mcp.webhook_events WHERE processed_at < now() - interval '30 days';
    DELETE FROM mcp.research_drafts WHERE expires_at < now() OR status IN ('canceled', 'expired');
    DELETE FROM mcp.research_outbox WHERE expires_at < now() OR (status = 'delivered' AND delivered_at < now() - interval '1 hour');
$$;

GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.research_drafts, mcp.research_outbox TO api_app;
GRANT SELECT ON mcp.research_drafts, mcp.research_outbox TO admin_app;

RESET ROLE;
