-- Apply as MCP database owner before enabling paired-device GitHub jobs.
ALTER TABLE mcp.desktop_devices
    ADD COLUMN IF NOT EXISTS accept_github boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT '';
ALTER TABLE mcp.desktop_devices
    DROP CONSTRAINT IF EXISTS desktop_devices_label_check;
ALTER TABLE mcp.desktop_devices
    ADD CONSTRAINT desktop_devices_label_check CHECK (length(label) <= 64);

ALTER TABLE mcp.desktop_jobs
    ADD COLUMN IF NOT EXISTS job_type text NOT NULL DEFAULT 'folder';
ALTER TABLE mcp.desktop_jobs
    ALTER COLUMN folder_id DROP NOT NULL;
ALTER TABLE mcp.desktop_jobs
    DROP CONSTRAINT IF EXISTS desktop_jobs_type_check;
ALTER TABLE mcp.desktop_jobs
    ADD CONSTRAINT desktop_jobs_type_check CHECK (job_type IN ('folder', 'github'));
ALTER TABLE mcp.desktop_jobs
    DROP CONSTRAINT IF EXISTS desktop_jobs_type_target_check;
ALTER TABLE mcp.desktop_jobs
    ADD CONSTRAINT desktop_jobs_type_target_check CHECK (
        (job_type = 'folder' AND folder_id IS NOT NULL AND length(folder_id) BETWEEN 1 AND 64)
        OR (job_type = 'github' AND folder_id IS NULL)
    );
