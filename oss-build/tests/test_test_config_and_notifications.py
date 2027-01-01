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
    assert "./rehearsal/test-secrets/discord_releases_webhook" in text
    assert "./rehearsal/test-secrets/discord_alerts_webhook" in text


def test_prepare_sh_prefers_real_test_discord_webhooks():
    text = (OSS_BUILD_ROOT / "rehearsal" / "prepare.sh").read_text(encoding="utf-8")
    assert "$HERE/test-secrets/discord_releases_webhook" in text
    assert "$HERE/test-secrets/discord_alerts_webhook" in text
    assert 'REHEARSAL_ALLOW_FAKE_DISCORD:-0' in text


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
    started_msg = next(m for c, m in channels_and_msgs if c == "releases" and "started" in m)
    assert "## \u25b8 Release 0.9.1 started" in started_msg
    assert "### Plan" in started_msg
    assert "1  checks on the commit" in started_msg

    checks_msg = next(m for c, m in channels_and_msgs if c == "releases" and "checks and build passed" in m)
    assert f"commit {sha[:10]}" in checks_msg
    assert "### Dry-run steps" in checks_msg

    live_msg = next(m for c, m in channels_and_msgs if c == "releases" and "is live at https://encrypp-test.pages.dev" in m)
    assert "## \u2713 release-0.9.1 is live at https://encrypp-test.pages.dev" in live_msg
    assert "### Release" in live_msg
    assert "\u25b8 Change: Test release 0.9.1" in live_msg
    assert "### Steps" in live_msg
    assert "\u2713 Deploy to Cloudflare Pages" in live_msg

    export_msg = next(m for c, m in channels_and_msgs if c == "releases" and "public repository has the source and the tag" in m)
    assert "## \u2713 Source for v0.9.1 is on the public repository" in export_msg
    assert "### What was pushed" in export_msg


def test_discord_notifications_failure_and_export_failure(pg, tmp_path, monkeypatch):
    r1, sha1 = _make_repo(tmp_path, "v0.9.2")
    notifier, delivered = _wire_fake_discord(tmp_path, monkeypatch)

    # 1. Build failure -> alerts channel with rich failure sections + log tail
    w_fail = Worker(
        BuildStore(pg.connect("build_app")),
        FakeGitHub(sha1, note="Test release 0.9.2"),
        notifier,
        FakeBuilder(answer={
            "kind": "failed",
            "reason": "tests failed",
            "steps": [{"name": "Tests", "result": "failed", "took": "4s"}],
            "tail": ["--- FAIL: TestX"],
        }),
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
    rej_msg = next(m for c, m in delivered if c == "alerts" and "rejected" in m)
    assert "## \u2717 Release v0.9.2 rejected" in rej_msg
    assert "### Reason" in rej_msg
    assert "### Steps so far" in rej_msg
    assert "### Last log lines" in rej_msg
    assert "--- FAIL: TestX" in rej_msg

    # 2. Deploy failure with rollback -> alerts channel
    delivered.clear()
    r2, sha2 = _make_repo(tmp_path, "v0.9.3")
    w_rb = Worker(
        BuildStore(pg.connect("build_app")),
        FakeGitHub(sha2, note="Test release 0.9.3"),
        notifier,
        FakeBuilder(),
        FakeSigner(),
        FakePublisher(release={
            "kind": "failed",
            "reason": "Live check failed",
            "rolled_back": True,
            "steps": [{"name": "Deploy", "result": "ok", "took": "2s"}, {"name": "Live check", "result": "failed", "took": "1s"}],
            "tail": ["live check: 404"],
        }),
        public_url="https://encrypp-test.pages.dev",
        live_version=lambda: (0, 9, 0),
        repo="TEST-xenon/encrypp-scanner-private",
        remote=str(r2),
        work_root=tmp_path / "work2",
        token=None,
        allowed_protocols="file",
    )
    queue(pg.connect("build_app"), tag="v0.9.3", sha=sha2)
    assert w_rb.run_once() is True
    rb_msg = next(m for c, m in delivered if c == "alerts" and "failed at sign and deploy" in m)
    assert "### Live site" in rb_msg
    assert "previous deployment was put back" in rb_msg
    assert "live check: 404" in rb_msg

    # 3. Live deploy succeeds, export fails -> releases (live) + alerts (export failed)
    delivered.clear()
    r3, sha3 = _make_repo(tmp_path, "v0.9.4")
    w_exp_fail = Worker(
        BuildStore(pg.connect("build_app")),
        FakeGitHub(sha3, note="Test release 0.9.4"),
        notifier,
        FakeBuilder(),
        FakeSigner(),
        FakePublisher(export={
            "kind": "failed",
            "reason": "Privacy check failed",
            "steps": [{"name": "Check nothing private", "result": "failed", "took": "1s"}],
            "tail": ["CHANGELOG.md failed"],
        }),
        public_url="https://encrypp-test.pages.dev",
        live_version=lambda: (0, 9, 0),
        repo="TEST-xenon/encrypp-scanner-private",
        remote=str(r3),
        work_root=tmp_path / "work3",
        token=None,
        allowed_protocols="file",
    )
    queue(pg.connect("build_app"), tag="v0.9.4", sha=sha3)
    assert w_exp_fail.run_once() is True
    assert any(c == "releases" and "is live at https://encrypp-test.pages.dev" in m for c, m in delivered)
    exp_fail_msg = next(m for c, m in delivered if c == "alerts" and "public export failed: Privacy check failed" in m)
    assert "## \u2717 Release v0.9.4: public export failed" in exp_fail_msg
    assert "### Steps so far" in exp_fail_msg
    assert "### Last log lines" in exp_fail_msg
