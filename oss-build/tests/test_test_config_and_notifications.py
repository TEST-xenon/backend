"""Tests for fail-closed test destination config and Discord notification coverage
(start, success, failure, and export status) using fake Discord webhooks."""

from __future__ import annotations

import json
import importlib.util
from pathlib import Path
import sys

import httpx
from fastapi.testclient import TestClient

from encrypp_common.notify import Notifier
from notifier.app import create_app
from oss_build.github import TagInfo
from oss_build.store import BuildStore
from oss_build.worker import Worker

OSS_BUILD_ROOT = Path(__file__).resolve().parents[1]
_tw_spec = importlib.util.spec_from_file_location("_test_worker", OSS_BUILD_ROOT / "services" / "oss-build" / "tests" / "test_worker.py")
_tw_mod = importlib.util.module_from_spec(_tw_spec)
_tw_spec.loader.exec_module(_tw_mod)
FakeBuilder = _tw_mod.FakeBuilder
FakeGitHub = _tw_mod.FakeGitHub
FakePublisher = _tw_mod.FakePublisher
FakeSigner = _tw_mod.FakeSigner
git = _tw_mod.git
queue = _tw_mod.queue


def test_compose_test_fails_closed_without_production_fallbacks():
    text = (OSS_BUILD_ROOT / "compose.test.yml").read_text(encoding="utf-8")
    for forbidden in ("oss.encrypp.com", "encrypp-oss", "encrypp/encrypScanner", "encrypp/encryppScannerPrivate"):
        assert forbidden not in text, f"compose.test.yml must not reference production value {forbidden!r}"
    for required in ("GITHUB_REPO: ${GITHUB_REPO:?", "LIVE_VERSION_URL: ${LIVE_VERSION_URL:?",
                     "PUBLISH_BASE_URL: ${PUBLISH_BASE_URL:?", "PUBLISH_PROJECT: ${PUBLISH_PROJECT:?",
                     "PUBLIC_REPO_URL: ${PUBLIC_REPO_URL:?"):
        assert required in text, f"compose.test.yml must fail closed on {required}"


def _wire_fake_discord(tmp_path, monkeypatch):
    delivered: list[tuple[str, str]] = []

    rel_hook = tmp_path / "rel_hook"
    alt_hook = tmp_path / "alt_hook"
    rel_hook.write_text("https://discord.test/api/webhooks/1/fake-releases", encoding="utf-8")
    alt_hook.write_text("https://discord.test/api/webhooks/2/fake-alerts", encoding="utf-8")
    monkeypatch.setenv("DISCORD_RELEASES_WEBHOOK_FILE", str(rel_hook))
    monkeypatch.setenv("DISCORD_ALERTS_WEBHOOK_FILE", str(alt_hook))

    def discord_handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.read())
        channel = "releases" if "fake-releases" in str(req.url) else "alerts"
        delivered.append((channel, payload["content"]))
        return httpx.Response(204)

    notifier_api = TestClient(create_app(httpx.Client(transport=httpx.MockTransport(discord_handler))))

    def bridge_handler(req: httpx.Request) -> httpx.Response:
        r = notifier_api.post("/notify", json=json.loads(req.read()))
        return httpx.Response(r.status_code, json=r.json())

    return Notifier("http://notifier.test", httpx.Client(transport=httpx.MockTransport(bridge_handler))), delivered


def _make_repo(tmp_path, tag="v0.9.1"):
    r = tmp_path / f"remote-{tag}"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "a.txt").write_text("one")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "first")
    git(r, "tag", "-a", tag, "-m", f"Test release {tag[1:]}")
    import subprocess
    sha = subprocess.run(["git", "-C", str(r), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return r, sha


def test_discord_notifications_start_success_and_export(pg, tmp_path, monkeypatch):
    r, sha = _make_repo(tmp_path, "v0.9.1")
    notifier, delivered = _wire_fake_discord(tmp_path, monkeypatch)
    w = Worker(
        BuildStore(pg.connect("build_app")),
        FakeGitHub(sha, note="Test release 0.9.1"),
        notifier,
        FakeBuilder(),
        FakeSigner(),
        FakePublisher(),
        public_url="https://encrypp-test.pages.dev",
        live_version=lambda: (0, 9, 0),
        repo="TEST-xenon/encrypp-scanner-private",
        remote=str(r),
        work_root=tmp_path / "work",
        token=None,
        allowed_protocols="file",
    )
    queue(pg.connect("build_app"), tag="v0.9.1", sha=sha)
    assert w.run_once() is True

    channels_and_msgs = [(c, m) for c, m in delivered]
    assert any(c == "releases" and "started" in m for c, m in channels_and_msgs)
    assert any(c == "releases" and "is live at https://encrypp-test.pages.dev" in m for c, m in channels_and_msgs)
    assert any(c == "releases" and "public repository has the source and the tag" in m for c, m in channels_and_msgs)


def test_discord_notifications_failure_and_export_failure(pg, tmp_path, monkeypatch):
    r1, sha1 = _make_repo(tmp_path, "v0.9.2")
    notifier, delivered = _wire_fake_discord(tmp_path, monkeypatch)

    # 1. Build failure -> alerts channel
    w_fail = Worker(
        BuildStore(pg.connect("build_app")),
        FakeGitHub(sha1, note="Test release 0.9.2"),
        notifier,
        FakeBuilder(answer={"kind": "failed", "reason": "tests failed", "steps": [], "tail": ["FAIL"]}),
        FakeSigner(),
        FakePublisher(),
        public_url="https://encrypp-test.pages.dev",
        live_version=lambda: (0, 9, 0),
        repo="TEST-xenon/encrypp-scanner-private",
        remote=str(r1),
        work_root=tmp_path / "work1",
        token=None,
        allowed_protocols="file",
    )
    queue(pg.connect("build_app"), tag="v0.9.2", sha=sha1)
    assert w_fail.run_once() is True
    assert any(c == "alerts" and "rejected" in m for c, m in delivered)

    # 2. Live deploy succeeds, export fails -> releases (live) + alerts (export failed)
    delivered.clear()
    r2, sha2 = _make_repo(tmp_path, "v0.9.3")
    w_exp_fail = Worker(
        BuildStore(pg.connect("build_app")),
        FakeGitHub(sha2, note="Test release 0.9.3"),
        notifier,
        FakeBuilder(),
        FakeSigner(),
        FakePublisher(export={"kind": "failed", "reason": "Privacy check failed", "steps": [], "tail": []}),
        public_url="https://encrypp-test.pages.dev",
        live_version=lambda: (0, 9, 0),
        repo="TEST-xenon/encrypp-scanner-private",
        remote=str(r2),
        work_root=tmp_path / "work2",
        token=None,
        allowed_protocols="file",
    )
    queue(pg.connect("build_app"), tag="v0.9.3", sha=sha2)
    assert w_exp_fail.run_once() is True
    assert any(c == "releases" and "is live at https://encrypp-test.pages.dev" in m for c, m in delivered)
    assert any(c == "alerts" and "public export failed: Privacy check failed" in m for c, m in delivered)
