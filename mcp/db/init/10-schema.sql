-- Tables of MCP-DESIGN 6.2. Owned by mcp_owner, which cannot log in. Needs the three roles to exist.
CREATE SCHEMA mcp AUTHORIZATION mcp_owner;
SET ROLE mcp_owner;

CREATE TABLE mcp.accounts (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    label      text NOT NULL,
    email      text,
    status     text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE mcp.invites (
    code_hash  text PRIMARY KEY,
    label      text NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);
CREATE TABLE mcp.consents (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id     uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    notice_version text NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('terms', 'content', 'research')),
    given          boolean NOT NULL,
    at             timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE mcp.api_keys (
    key_id       text PRIMARY KEY,
    account_id   uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    secret_hash  text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    last_used_on date
);
CREATE TABLE mcp.scans (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    kind                text NOT NULL CHECK (kind IN ('sample', 'github', 'report', 'desktop')),
    target              text NOT NULL,
    commit              text,
    status              text NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued', 'fetching', 'analyzing', 'done', 'failed', 'canceled', 'deleted')),
    error_code          text,
    priority            integer NOT NULL DEFAULT 0,
    attempts            integer NOT NULL DEFAULT 0,
    max_attempts        integer NOT NULL DEFAULT 2 CHECK (max_attempts BETWEEN 1 AND 5),
    lease_owner         text,
    lease_expires_at    timestamptz,
    heartbeat_at        timestamptz,
    cancel_requested_at timestamptz,
    next_retry_at       timestamptz,
    installation_id     bigint,
    github_repo         text,
    reservation_id      uuid,
    created_at          timestamptz NOT NULL DEFAULT now(),
    started_at          timestamptz,
    finished_at         timestamptz,
    expires_at          timestamptz NOT NULL DEFAULT now() + interval '7 days'
);
CREATE INDEX scans_queue ON mcp.scans (priority DESC, created_at) WHERE status = 'queued';
CREATE INDEX scans_retry ON mcp.scans (next_retry_at) WHERE status = 'queued' AND next_retry_at IS NOT NULL;
CREATE INDEX scans_lease ON mcp.scans (lease_expires_at) WHERE status IN ('fetching', 'analyzing');
CREATE INDEX scans_account ON mcp.scans (account_id, created_at);
CREATE INDEX scans_account_active ON mcp.scans (account_id) WHERE status IN ('queued', 'fetching', 'analyzing');
CREATE TABLE mcp.desktop_devices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    pair_code_hash text UNIQUE,
    pair_expires_at timestamptz,
    token_hash text UNIQUE,
    token_expires_at timestamptz,
    accept_github boolean NOT NULL DEFAULT false,
    label text NOT NULL DEFAULT '' CHECK (length(label) <= 64),
    last_seen_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX desktop_devices_account ON mcp.desktop_devices (account_id);
CREATE TABLE mcp.desktop_folders (
    device_id uuid NOT NULL REFERENCES mcp.desktop_devices ON DELETE CASCADE,
    folder_id text NOT NULL CHECK (length(folder_id) BETWEEN 1 AND 64),
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    PRIMARY KEY (device_id, folder_id)
);
CREATE TABLE mcp.desktop_jobs (
    scan_id uuid PRIMARY KEY REFERENCES mcp.scans ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES mcp.desktop_devices ON DELETE CASCADE,
    job_type text NOT NULL DEFAULT 'folder' CHECK (job_type IN ('folder', 'github')),
    folder_id text,
    claimed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT desktop_jobs_type_target_check CHECK (
        (job_type = 'folder' AND folder_id IS NOT NULL AND length(folder_id) BETWEEN 1 AND 64)
        OR (job_type = 'github' AND folder_id IS NULL)
    )
);
CREATE INDEX desktop_jobs_device ON mcp.desktop_jobs (device_id, created_at) WHERE claimed_at IS NULL;
CREATE TABLE mcp.identities (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    provider   text NOT NULL CHECK (provider IN ('auth0', 'oauth', 'supabase')),
    issuer     text NOT NULL,
    subject    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);
CREATE INDEX identities_account ON mcp.identities (account_id);
CREATE TABLE mcp.github_installations (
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
CREATE INDEX github_installations_account ON mcp.github_installations (account_id, status);
CREATE TABLE mcp.github_repo_grants (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    installation_id bigint NOT NULL CHECK (installation_id > 0),
    owner           text NOT NULL,
    repo            text NOT NULL,
    last_verified_at timestamptz,
    revoked_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, installation_id, owner, repo)
);
CREATE INDEX github_repo_grants_lookup ON mcp.github_repo_grants (account_id, owner, repo) WHERE revoked_at IS NULL;
CREATE TABLE mcp.entitlements (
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
CREATE TABLE mcp.usage_reservations (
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
CREATE INDEX usage_reservations_account_time ON mcp.usage_reservations (account_id, created_at);
CREATE INDEX usage_reservations_scan ON mcp.usage_reservations (scan_id) WHERE scan_id IS NOT NULL;
CREATE TABLE mcp.scan_results (
    scan_id  uuid PRIMARY KEY REFERENCES mcp.scans ON DELETE CASCADE,
    summary  jsonb NOT NULL,
    findings jsonb NOT NULL,
    coverage jsonb NOT NULL,
    leads    jsonb NOT NULL DEFAULT '[]'
);
CREATE TABLE mcp.activity (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    at          timestamptz NOT NULL DEFAULT now(),
    tool        text NOT NULL,
    scan_kind   text,
    outcome     text NOT NULL,
    error       text,
    duration_ms integer NOT NULL,
    in_bytes    integer NOT NULL,
    out_bytes   integer NOT NULL,
    counts      jsonb,
    client_name text
);
CREATE TABLE mcp.activity_content (
    activity_id uuid NOT NULL,
    account_id  uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    sealed      bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL DEFAULT now() + interval '90 days'
);
CREATE TABLE mcp.github_oauth_states (
    state_hash    text PRIMARY KEY,
    account_id    uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    code_verifier text NOT NULL,
    return_to     text,
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX github_oauth_states_account ON mcp.github_oauth_states (account_id, expires_at);
CREATE TABLE mcp.github_user_tokens (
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
CREATE TABLE mcp.webhook_events (
    provider     text NOT NULL CHECK (provider IN ('github', 'stripe')),
    event_id     text NOT NULL,
    event_type   text NOT NULL,
    processed_at timestamptz NOT NULL DEFAULT now(),
    outcome      text NOT NULL DEFAULT 'processed',
    PRIMARY KEY (provider, event_id)
);
CREATE INDEX webhook_events_processed ON mcp.webhook_events (processed_at);
CREATE TABLE mcp.billing_customers (
    account_id  uuid PRIMARY KEY REFERENCES mcp.accounts ON DELETE CASCADE,
    provider    text NOT NULL CHECK (provider IN ('stripe', 'manual')),
    customer_id text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, customer_id)
);
CREATE TABLE mcp.billing_subscriptions (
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
CREATE INDEX billing_subscriptions_account ON mcp.billing_subscriptions (account_id, updated_at DESC);
CREATE TABLE mcp.credit_ledger (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    delta           integer NOT NULL CHECK (delta <> 0),
    kind            text NOT NULL CHECK (kind IN ('grant', 'reserve', 'settle', 'refund', 'expire')),
    idempotency_key text NOT NULL UNIQUE,
    reference_id    text,
    note            text,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX credit_ledger_account ON mcp.credit_ledger (account_id, created_at DESC);
CREATE TABLE mcp.feedback (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    message    text NOT NULL,
    verdict    text,
    category   text,
    at         timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE mcp.research_drafts (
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
CREATE INDEX research_drafts_account ON mcp.research_drafts (account_id, created_at DESC);
CREATE INDEX research_drafts_expires ON mcp.research_drafts (expires_at);
CREATE TABLE mcp.research_outbox (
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
CREATE INDEX research_outbox_pending ON mcp.research_outbox (next_attempt_at) WHERE status = 'pending';
CREATE INDEX research_outbox_account ON mcp.research_outbox (account_id) WHERE account_id IS NOT NULL;
CREATE INDEX research_outbox_expires ON mcp.research_outbox (expires_at);
RESET ROLE;
