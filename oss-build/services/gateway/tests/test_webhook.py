import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from encrypp_common.notify import Notifier, Throttle
from gateway.app import create_app
from gateway.store import PgStore
from gateway.webhook import MAX_BODY_BYTES, SlidingWindow

SECRET = b"test-secret"
SHA = "a" * 40
D1 = "11111111-1111-1111-1111-111111111111"
D2 = "22222222-2222-2222-2222-222222222222"


class Alerts:
    def __init__(self):
        self.sent = []

    def client(self):
        def handler(req):
            self.sent.append(json.loads(req.read())["message"])
            return httpx.Response(200)
        return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture
def env(pg, clean):
    alerts = Alerts()
    notifier = Notifier("http://n", alerts.client())
    store = PgStore(lambda: pg.connect("gateway_app"))
    app = create_app(SECRET, store, notifier)
    return TestClient(app), clean, alerts, (store, notifier)


def sign(body: bytes, secret=SECRET) -> str:
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


def post(client, payload, *, event="push", delivery=D1, sig=None, body=None):
    raw = body if body is not None else json.dumps(payload).encode()
    headers = {"x-github-event": event, "x-github-delivery": delivery,
               "x-hub-signature-256": sig if sig is not None else sign(raw)}
    return client.post("/webhooks/github", content=raw, headers=headers)


def tag_push(tag="v1.2.3", sha=SHA):
    return {"ref": f"refs/tags/{tag}", "after": sha, "deleted": False}


def test_valid_tag_push_is_queued(env):
    client, db, _, _ = env
    r = post(client, tag_push())
    assert (r.status_code, r.json()) == (202, {"status": "queued"})
    row = db.execute("SELECT tag, sha, source, status FROM release_requests").fetchone()
    assert row == {"tag": "v1.2.3", "sha": SHA, "source": "webhook", "status": "requested"}


def test_bad_or_missing_signature_is_rejected_and_alerted(env):
    client, db, alerts, _ = env
    assert post(client, tag_push(), sig="sha256=" + "0" * 64).status_code == 401
    assert post(client, tag_push(), sig="").status_code == 401
    assert post(client, tag_push(), sig=sign(b"{}", b"wrong-secret")).status_code == 401
    assert db.execute("SELECT count(*) AS n FROM release_requests").fetchone()["n"] == 0
    assert len(alerts.sent) == 1 and "bad signature" in alerts.sent[0]      # throttled to one alert


def test_replayed_delivery_is_ignored(env):
    client, db, _, _ = env
    assert post(client, tag_push("v1.0.0")).json() == {"status": "queued"}
    again = post(client, tag_push("v1.0.1"), delivery=D1)           # same delivery id, different content
    assert again.json() == {"status": "duplicate"}
    assert db.execute("SELECT count(*) AS n FROM release_requests").fetchone()["n"] == 1


def test_same_tag_twice_is_known(env):
    client, _, _, _ = env
    post(client, tag_push())
    assert post(client, tag_push(), delivery=D2).json() == {"status": "known"}


@pytest.mark.parametrize("payload", [
    {"ref": "refs/heads/main", "after": SHA},
    {"ref": "refs/tags/release-1", "after": SHA},
    {"ref": "refs/tags/v1.2.3-rc1", "after": SHA},
    {"ref": "refs/tags/v1.2.3", "after": SHA, "deleted": True},
    {"ref": "refs/tags/v1.2.3", "after": "xyz"},
    {"ref": ["refs/tags/v1.2.3"], "after": SHA},
])
def test_not_a_release_tag_is_ignored(env, payload):
    client, db, _, _ = env
    assert post(client, payload).json() == {"status": "ignored"}
    assert db.execute("SELECT count(*) AS n FROM release_requests").fetchone()["n"] == 0


def test_ping_other_events_and_bad_json(env):
    client, _, _, _ = env
    assert post(client, {}, event="ping").json() == {"status": "pong"}
    assert post(client, {}, event="issues", delivery=D2).json() == {"status": "ignored"}
    assert post(client, None, body=b"not json").status_code == 400
    assert post(client, None, body=b"[1,2]").status_code == 400


def test_bad_delivery_id(env):
    client, _, _, _ = env
    assert post(client, tag_push(), delivery="not-a-uuid").status_code == 400


def test_oversized_body_is_refused_before_anything_else(env):
    client, _, alerts, _ = env
    assert post(client, None, body=b"x" * (MAX_BODY_BYTES + 1)).status_code == 413
    assert "too large" in alerts.sent[0]


def test_rate_limit(pg, clean):
    store = PgStore(lambda: pg.connect("gateway_app"))
    notifier = Notifier("http://n", Alerts().client())
    app = create_app(SECRET, store, notifier, limiter=SlidingWindow(2, 60.0), throttle=Throttle(60.0))
    client = TestClient(app)
    codes = [post(client, {}, event="ping").status_code for _ in range(4)]
    assert codes == [200, 200, 429, 429]


def test_healthz_and_no_api_docs(env):
    client, _, _, _ = env
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404
