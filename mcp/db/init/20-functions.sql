-- The two clean-up functions api_app may run. They run as the owner and return no data.
SET ROLE mcp_owner;

CREATE FUNCTION mcp.purge_expired() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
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

CREATE FUNCTION mcp.upsert_entitlement(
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

CREATE FUNCTION mcp.delete_content_of(account uuid) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    DELETE FROM mcp.activity_content WHERE account_id = account;
$$;

-- Reap expired worker leases back to queued (up to max_attempts) or failed.
CREATE FUNCTION mcp.reap_expired_leases() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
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
REVOKE ALL ON FUNCTION mcp.delete_content_of(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION mcp.reap_expired_leases() FROM PUBLIC;
REVOKE ALL ON FUNCTION mcp.upsert_entitlement(uuid,text,text,text,text,integer,integer,integer,integer,integer,boolean,boolean,boolean,timestamptz,timestamptz) FROM PUBLIC;
RESET ROLE;
