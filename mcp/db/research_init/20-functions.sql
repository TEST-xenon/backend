SET ROLE research_owner;

CREATE OR REPLACE FUNCTION research.purge_expired() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    deleted_count integer := 0;
    n integer := 0;
BEGIN
    DELETE FROM research.lookup_events WHERE expires_at < now();
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    DELETE FROM research.finding_filter_receipts WHERE expires_at < now();
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    DELETE FROM research.finding_filter_usage WHERE expires_at < now();
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    DELETE FROM research.submissions WHERE expires_at < now();
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    DELETE FROM research.consents WHERE expires_at < now();
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    RETURN deleted_count;
END;
$$;

CREATE OR REPLACE FUNCTION research.delete_actor_data(p_actor_id text) RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    deleted_count integer := 0;
    n integer := 0;
BEGIN
    DELETE FROM research.lookup_events WHERE research_actor_id = p_actor_id;
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    DELETE FROM research.finding_filter_receipts WHERE research_actor_id = p_actor_id;
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    DELETE FROM research.submissions WHERE research_actor_id = p_actor_id;
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    DELETE FROM research.consents WHERE research_actor_id = p_actor_id;
    GET DIAGNOSTICS n = ROW_COUNT;
    deleted_count := deleted_count + n;

    RETURN deleted_count;
END;
$$;

REVOKE ALL ON FUNCTION research.purge_expired() FROM PUBLIC;
REVOKE ALL ON FUNCTION research.delete_actor_data(text) FROM PUBLIC;
RESET ROLE;
