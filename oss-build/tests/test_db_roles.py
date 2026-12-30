"""The database really enforces least privilege: the public door can add rows and nothing else."""
import psycopg
import pytest


def test_gateway_can_only_add(pg, clean):
    gw = pg.connect("gateway_app")
    gw.execute("INSERT INTO webhook_deliveries (delivery_id, event) VALUES ('d1', 'push')")
    gw.execute("INSERT INTO release_requests (tag, sha, source) VALUES ('v1.0.0', 'a', 'webhook')")
    for sql in ("SELECT * FROM release_requests", "SELECT * FROM webhook_deliveries",
                "UPDATE release_requests SET status = 'staged'", "DELETE FROM release_requests",
                "SELECT * FROM run_steps", "INSERT INTO run_steps (request_id, step, outcome, started_at) VALUES (1, 'x', 'ok', now())"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            gw.execute(sql)


def test_gateway_replay_and_duplicate_are_detected_without_reading(pg, clean):
    gw = pg.connect("gateway_app")
    first = gw.execute("INSERT INTO webhook_deliveries (delivery_id, event) VALUES ('d1', 'push') ON CONFLICT DO NOTHING")
    again = gw.execute("INSERT INTO webhook_deliveries (delivery_id, event) VALUES ('d1', 'push') ON CONFLICT DO NOTHING")
    assert (first.rowcount, again.rowcount) == (1, 0)


def test_builder_cannot_touch_webhook_log_or_delete(pg, clean):
    b = pg.connect("build_app")
    for sql in ("SELECT * FROM webhook_deliveries", "DELETE FROM release_requests", "DELETE FROM run_steps"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            b.execute(sql)
