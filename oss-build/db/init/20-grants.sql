-- Least privilege. The roles themselves are created by 01-roles.sh (passwords come from secret files).
-- gateway_app: public door. It may only add rows; it cannot read or change anything.
-- build_app:   the release worker. It reads and updates requests and records steps.

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

GRANT INSERT ON webhook_deliveries, release_requests TO gateway_app;
GRANT USAGE ON SEQUENCE release_requests_id_seq TO gateway_app;

GRANT SELECT, INSERT, UPDATE ON release_requests TO build_app;
GRANT SELECT, INSERT ON run_steps TO build_app;
GRANT SELECT, INSERT, UPDATE ON scheduler_state TO build_app;
GRANT USAGE ON SEQUENCE release_requests_id_seq, run_steps_id_seq TO build_app;
