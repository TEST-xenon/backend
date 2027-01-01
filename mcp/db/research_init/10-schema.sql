-- Private research database schema (separate PostgreSQL instance from operational mcp DB).
CREATE SCHEMA IF NOT EXISTS research AUTHORIZATION research_owner;
SET ROLE research_owner;

CREATE TABLE IF NOT EXISTS research.consents (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    research_actor_id text NOT NULL CHECK (length(research_actor_id) BETWEEN 16 AND 128),
    consent_version   text NOT NULL CHECK (length(consent_version) BETWEEN 1 AND 64),
    opted_in          boolean NOT NULL,
    at                timestamptz NOT NULL DEFAULT now(),
    expires_at        timestamptz NOT NULL DEFAULT now() + interval '12 months'
);
CREATE INDEX IF NOT EXISTS research_consents_actor ON research.consents (research_actor_id, at DESC);

CREATE TABLE IF NOT EXISTS research.lookup_events (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    idempotency_key      text NOT NULL UNIQUE,
    research_actor_id    text NOT NULL CHECK (length(research_actor_id) BETWEEN 16 AND 128),
    sanitized_term       text NOT NULL CHECK (length(sanitized_term) BETWEEN 1 AND 64),
    normalized_term      text NOT NULL CHECK (length(normalized_term) BETWEEN 1 AND 64),
    matched              boolean NOT NULL,
    matched_algorithm_id text CHECK (matched_algorithm_id IS NULL OR length(matched_algorithm_id) <= 128),
    metadata             jsonb NOT NULL DEFAULT '{}'::jsonb,
    consent_version      text NOT NULL CHECK (length(consent_version) BETWEEN 1 AND 64),
    consented_at         timestamptz NOT NULL,
    provenance           text NOT NULL CHECK (length(provenance) BETWEEN 1 AND 64),
    created_at           timestamptz NOT NULL DEFAULT now(),
    expires_at           timestamptz NOT NULL DEFAULT now() + interval '90 days'
);
CREATE INDEX IF NOT EXISTS research_lookup_actor ON research.lookup_events (research_actor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS research_lookup_expires ON research.lookup_events (expires_at);

CREATE TABLE IF NOT EXISTS research.finding_filter_usage (
    day                   date NOT NULL,
    scan_kind             text NOT NULL CHECK (scan_kind IN ('sample', 'github', 'desktop', 'unknown')),
    triage                text NOT NULL CHECK (triage IN ('review', 'background')),
    min_severity          text NOT NULL CHECK (min_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    has_algorithm_filter  boolean NOT NULL,
    algorithm_filter      text NOT NULL DEFAULT '' CHECK (length(algorithm_filter) <= 64),
    call_count            bigint NOT NULL DEFAULT 0 CHECK (call_count >= 0),
    total_matches_sum     bigint NOT NULL DEFAULT 0 CHECK (total_matches_sum >= 0),
    returned_count_sum    bigint NOT NULL DEFAULT 0 CHECK (returned_count_sum >= 0),
    last_seen_at          timestamptz NOT NULL DEFAULT now(),
    expires_at            timestamptz NOT NULL DEFAULT now() + interval '90 days',
    PRIMARY KEY (day, scan_kind, triage, min_severity, has_algorithm_filter, algorithm_filter)
);
CREATE INDEX IF NOT EXISTS research_filter_usage_expires ON research.finding_filter_usage (expires_at);

CREATE TABLE IF NOT EXISTS research.finding_filter_receipts (
    idempotency_key   text PRIMARY KEY,
    research_actor_id text NOT NULL CHECK (length(research_actor_id) BETWEEN 16 AND 128),
    day               date NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    expires_at        timestamptz NOT NULL DEFAULT now() + interval '90 days'
);
CREATE INDEX IF NOT EXISTS research_filter_receipts_actor ON research.finding_filter_receipts (research_actor_id);
CREATE INDEX IF NOT EXISTS research_filter_receipts_expires ON research.finding_filter_receipts (expires_at);

CREATE TABLE IF NOT EXISTS research.submissions (
    submission_id         uuid PRIMARY KEY,
    idempotency_key       text NOT NULL UNIQUE,
    research_actor_id     text NOT NULL CHECK (length(research_actor_id) BETWEEN 16 AND 128),
    submission_type       text NOT NULL CHECK (submission_type IN ('scan_example', 'detection_feedback', 'conversation_example')),
    consent_version       text NOT NULL CHECK (length(consent_version) BETWEEN 1 AND 64),
    consented_at          timestamptz NOT NULL,
    provenance            text NOT NULL CHECK (length(provenance) BETWEEN 1 AND 64),
    scan_id               uuid,
    finding_id            text CHECK (finding_id IS NULL OR length(finding_id) <= 128),
    review_status         text NOT NULL DEFAULT 'unverified' CHECK (review_status IN ('unverified', 'reviewed', 'withdrawn')),
    code_context_approved boolean NOT NULL DEFAULT false,
    payload_sha256        text NOT NULL CHECK (length(payload_sha256) = 64),
    payload               jsonb NOT NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    expires_at            timestamptz NOT NULL DEFAULT now() + interval '180 days'
);
CREATE INDEX IF NOT EXISTS research_submissions_actor ON research.submissions (research_actor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS research_submissions_expires ON research.submissions (expires_at);
CREATE INDEX IF NOT EXISTS research_submissions_scan ON research.submissions (scan_id) WHERE scan_id IS NOT NULL;

RESET ROLE;
