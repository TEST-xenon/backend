-- Apply as the MCP database owner on existing installations before enabling the desktop bridge.
ALTER TABLE mcp.scans DROP CONSTRAINT IF EXISTS scans_kind_check;
ALTER TABLE mcp.scans ADD CONSTRAINT scans_kind_check CHECK (kind IN ('sample', 'github', 'report', 'desktop'));

CREATE TABLE IF NOT EXISTS mcp.desktop_devices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES mcp.accounts ON DELETE CASCADE,
    pair_code_hash text UNIQUE,
    pair_expires_at timestamptz,
    token_hash text UNIQUE,
    token_expires_at timestamptz,
    last_seen_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS desktop_devices_account ON mcp.desktop_devices (account_id);
CREATE TABLE IF NOT EXISTS mcp.desktop_folders (
    device_id uuid NOT NULL REFERENCES mcp.desktop_devices ON DELETE CASCADE,
    folder_id text NOT NULL CHECK (length(folder_id) BETWEEN 1 AND 64),
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    PRIMARY KEY (device_id, folder_id)
);
CREATE TABLE IF NOT EXISTS mcp.desktop_jobs (
    scan_id uuid PRIMARY KEY REFERENCES mcp.scans ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES mcp.desktop_devices ON DELETE CASCADE,
    folder_id text NOT NULL,
    claimed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS desktop_jobs_device ON mcp.desktop_jobs (device_id, created_at) WHERE claimed_at IS NULL;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.desktop_devices, mcp.desktop_folders, mcp.desktop_jobs TO api_app;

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
$$;
