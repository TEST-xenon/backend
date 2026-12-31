REVOKE ALL ON SCHEMA public FROM PUBLIC;
SET ROLE research_owner;

GRANT USAGE ON SCHEMA research TO research_ingest;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    research.consents,
    research.lookup_events,
    research.finding_filter_usage,
    research.finding_filter_receipts,
    research.submissions
    TO research_ingest;
GRANT EXECUTE ON FUNCTION research.purge_expired(), research.delete_actor_data(text) TO research_ingest;

RESET ROLE;
