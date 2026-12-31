-- MCP-DESIGN 6.3: api_app does normal work and can only add to the logs; admin_app is used only by the admin command.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SET ROLE mcp_owner;

GRANT USAGE ON SCHEMA mcp TO api_app, admin_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.accounts, mcp.api_keys, mcp.scans, mcp.scan_results TO api_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.research_drafts, mcp.research_outbox TO api_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.desktop_devices, mcp.desktop_folders, mcp.desktop_jobs TO api_app;
GRANT SELECT, INSERT, DELETE ON mcp.identities TO api_app;
GRANT SELECT, INSERT, UPDATE ON mcp.github_installations, mcp.github_repo_grants TO api_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.github_oauth_states, mcp.github_user_tokens TO api_app;
GRANT SELECT, INSERT ON mcp.webhook_events, mcp.credit_ledger TO api_app;
GRANT SELECT, INSERT, UPDATE ON mcp.billing_customers, mcp.billing_subscriptions TO api_app;
GRANT SELECT ON mcp.entitlements TO api_app;
GRANT SELECT, INSERT, UPDATE ON mcp.usage_reservations TO api_app;
GRANT SELECT ON mcp.invites TO api_app;
GRANT UPDATE (used_at) ON mcp.invites TO api_app;
GRANT SELECT, INSERT ON mcp.consents TO api_app;
GRANT USAGE ON SEQUENCE mcp.consents_id_seq TO api_app;
GRANT INSERT ON mcp.activity, mcp.activity_content, mcp.feedback TO api_app;
GRANT SELECT (id) ON mcp.feedback TO api_app;
GRANT EXECUTE ON FUNCTION mcp.purge_expired(), mcp.delete_content_of(uuid), mcp.reap_expired_leases() TO api_app;
GRANT EXECUTE ON FUNCTION mcp.upsert_entitlement(uuid,text,text,text,text,integer,integer,integer,integer,integer,boolean,boolean,boolean,timestamptz,timestamptz) TO api_app;

GRANT SELECT, INSERT ON mcp.invites TO admin_app;
GRANT SELECT ON mcp.accounts, mcp.consents, mcp.activity, mcp.activity_content, mcp.feedback, mcp.identities, mcp.github_installations, mcp.github_repo_grants, mcp.usage_reservations, mcp.webhook_events, mcp.billing_customers, mcp.billing_subscriptions, mcp.credit_ledger, mcp.research_drafts, mcp.research_outbox TO admin_app;
GRANT SELECT, INSERT, UPDATE ON mcp.entitlements TO admin_app;
GRANT UPDATE (status) ON mcp.accounts TO admin_app;
RESET ROLE;
