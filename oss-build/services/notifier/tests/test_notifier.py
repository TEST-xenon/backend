import httpx
from fastapi.testclient import TestClient

from notifier.app import MAX_MESSAGE_CHARS, clean, create_app


def make(tmp_path, monkeypatch, handler, hook="https://discord.test/hook/SECRET"):
    f = tmp_path / "hook"
    f.write_text(hook)
    monkeypatch.setenv("DISCORD_RELEASES_WEBHOOK_FILE", str(f))
    monkeypatch.setenv("DISCORD_ALERTS_WEBHOOK_FILE", str(tmp_path / "missing"))
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return TestClient(create_app(client))


def test_sends_without_mentions(tmp_path, monkeypatch):
    seen = {}

    def handler(req):
        seen["url"], seen["json"] = str(req.url), req.read()
        return httpx.Response(204)

    c = make(tmp_path, monkeypatch, handler)
    r = c.post("/notify", json={"channel": "releases", "message": "hello @everyone"})
    assert r.json() == {"status": "sent"}
    assert b'"parse":[]' in seen["json"].replace(b" ", b"")


def test_unset_channel_is_dropped(tmp_path, monkeypatch):
    c = make(tmp_path, monkeypatch, lambda req: httpx.Response(500))
    assert c.post("/notify", json={"channel": "alerts", "message": "x"}).json() == {"status": "not-set-up"}


def test_unknown_channel_and_empty_message_refused(tmp_path, monkeypatch):
    c = make(tmp_path, monkeypatch, lambda req: httpx.Response(204))
    assert c.post("/notify", json={"channel": "other", "message": "x"}).status_code == 422
    assert c.post("/notify", json={"channel": "alerts", "message": ""}).status_code == 422


def test_discord_down_is_reported_not_raised(tmp_path, monkeypatch):
    def boom(req):
        raise httpx.ConnectError("down")

    c = make(tmp_path, monkeypatch, boom)
    assert c.post("/notify", json={"channel": "releases", "message": "x"}).json() == {"status": "failed"}


def test_clean_strips_control_characters_and_caps():
    assert clean("a\x1b[31mb\x00") == "a[31mb"
    assert len(clean("x" * 5000)) == MAX_MESSAGE_CHARS
