import json
import subprocess

import httpx
import pytest

from encrypp_common.notify import Notifier
from oss_build.github import GitHub, TagInfo
from oss_build.store import BuildStore
from oss_build.worker import Worker

LIVE = (0, 6, 0)


def git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                    "-c", "tag.gpgsign=false", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "remote"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "a.txt").write_text("one")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "first")
    git(r, "tag", "-a", "v0.7.0", "-m", "Notes for 0.7.0\nmore")
    sha = subprocess.run(["git", "-C", str(r), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return r, sha


class FakeGitHub:
    def __init__(self, commit, annotated=True, on_main=True, note="Notes for 0.7.0", tags=()):
        self.commit, self.annotated, self.on_main, self.note, self.tags = commit, annotated, on_main, note, list(tags)
        self._repo = "x/y"

    def tag_info(self, tag):
        return TagInfo(self.commit, self.annotated, self.note) if self.commit else None

    def is_on_branch(self, commit, branch):
        return self.on_main

    def tag_names(self):
        return self.tags


class Sink:
    def __init__(self):
        self.msgs = []

    def notifier(self):
        def handler(req):
            self.msgs.append(json.loads(req.read()))
            return httpx.Response(200)
        return Notifier("http://n", httpx.Client(transport=httpx.MockTransport(handler)))


class FakeBuilder:
    def __init__(self, answer=None, error=None):
        self.answer = answer or {"kind": "passed", "reason": "", "steps": [
            {"name": "Tests (gofmt, go vet, go test)", "result": "ok", "took": "3s"},
            {"name": "Build 6 platforms", "result": "ok", "took": "2s"}], "tail": []}
        self.error, self.calls = error, []

    def dry_run(self, checkout, version, summary):
        self.calls.append((checkout, version, summary))
        if self.error:
            raise self.error
        return self.answer


class FakeSigner:
    def __init__(self, error=None):
        self.opened, self.revoked, self.error = [], [], error

    def open_grant(self, version):
        if self.error:
            raise self.error
        self.opened.append(version)
        return "g" * 30

    def revoke(self, token):
        self.revoked.append(token)


class FakePublisher:
    def __init__(self, release=None, export=None):
        self.release_answer = release or {"kind": "passed", "reason": "", "tail": [], "rolled_back": False, "steps": [
            {"name": "Deploy to Cloudflare Pages (x)", "result": "ok", "took": "20s"},
            {"name": "Live check", "result": "ok", "took": "30s"}]}
        self.export_answer = export or {"kind": "passed", "reason": "", "tail": [], "steps": []}
        self.calls = []

    def release(self, checkout, version, summary, grant):
        self.calls.append(("release", checkout, version, summary, grant))
        return self.release_answer

    def export(self, checkout, version):
        self.calls.append(("export", checkout, version))
        return self.export_answer


def make(pg, tmp_path, repo, gh, live=lambda: LIVE, builder=None, signer=None, publisher=None):
    r, _ = repo
    sink = Sink()
    w = Worker(BuildStore(pg.connect("build_app")), gh, sink.notifier(), builder or FakeBuilder(),
               signer or FakeSigner(), publisher or FakePublisher(), public_url="https://live.test",
               live_version=live, repo="x/y",
               remote=str(r), work_root=tmp_path / "work", token=None, allowed_protocols="file")
    return w, sink


def queue(db, tag="v0.7.0", sha=None, source="webhook"):
    db.execute("INSERT INTO release_requests (tag, sha, source) VALUES (%s, %s, %s)", (tag, sha, source))


def status(db):
    return db.execute("SELECT status, detail FROM release_requests").fetchone()


def test_good_release_goes_all_the_way_to_the_public_repository(pg, clean, tmp_path, repo):
    _, sha = repo
    builder, signer, publisher = FakeBuilder(), FakeSigner(), FakePublisher()
    w, sink = make(pg, tmp_path, repo, FakeGitHub(sha), builder=builder, signer=signer, publisher=publisher)
    queue(clean, sha=sha)
    assert w.run_once() is True
    assert status(clean) == {"status": "published", "detail": "live and exported"}
    name = f"v0.7.0-{sha[:12]}"
    assert builder.calls == [(name, "0.7.0", "Notes for 0.7.0")]
    assert publisher.calls == [("release", name, "0.7.0", "Notes for 0.7.0", "g" * 30), ("export", name, "0.7.0")]
    assert signer.opened == ["0.7.0"] and signer.revoked == ["g" * 30]                 # the grant is closed after the release
    texts = [m["message"] for m in sink.msgs]
    assert any("is live at https://live.test" in x for x in texts) and any("public repository has the source" in x for x in texts)
    assert (tmp_path / "work" / f"v0.7.0-{sha[:12]}" / "a.txt").read_text() == "one"
    steps = [r["step"] for r in clean.execute("SELECT step FROM run_steps ORDER BY id").fetchall()]
    assert steps == ["verify", "checkout", "Tests (gofmt, go vet, go test)", "Build 6 platforms",
                     "Deploy to Cloudflare Pages (x)", "Live check", "export"]
    assert w.run_once() is False                                   # nothing else waiting


@pytest.mark.parametrize("gh_kwargs, reason", [
    ({"annotated": False}, "not annotated"),
    ({"on_main": False}, "not on main"),
])
def test_policy_rejections(pg, clean, tmp_path, repo, gh_kwargs, reason):
    _, sha = repo
    w, sink = make(pg, tmp_path, repo, FakeGitHub(sha, **gh_kwargs))
    queue(clean, sha=sha)
    w.run_once()
    got = status(clean)
    assert got["status"] == "rejected" and reason in got["detail"]
    assert not (tmp_path / "work").exists()                        # nothing was fetched
    assert any(m["channel"] == "alerts" for m in sink.msgs)


def test_missing_tag_and_moved_tag_are_rejected(pg, clean, tmp_path, repo):
    _, sha = repo
    w, _ = make(pg, tmp_path, repo, FakeGitHub(None))
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "rejected"
    clean.execute("TRUNCATE run_steps, release_requests RESTART IDENTITY CASCADE")
    w, _ = make(pg, tmp_path, repo, FakeGitHub(sha))
    queue(clean, sha="b" * 40)                                      # webhook announced another commit
    w.run_once()
    assert "does not point at the commit" in status(clean)["detail"]


def test_version_must_be_higher_than_live(pg, clean, tmp_path, repo):
    _, sha = repo
    w, _ = make(pg, tmp_path, repo, FakeGitHub(sha), live=lambda: (0, 7, 0))
    queue(clean, sha=sha)
    w.run_once()
    got = status(clean)
    assert got["status"] == "rejected" and "not higher" in got["detail"]


def test_live_site_unreachable_fails_closed_and_is_retried_by_the_daily_check(pg, clean, tmp_path, repo):
    _, sha = repo

    def down():
        raise httpx.ConnectError("down")

    w, sink = make(pg, tmp_path, repo, FakeGitHub(sha), live=down)
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "failed"
    w2, _ = make(pg, tmp_path, repo, FakeGitHub(sha))               # site is back
    w2.run_once()                                                   # daily check is due: requeues, then builds
    assert status(clean)["status"] == "published"


def test_checkout_refuses_a_tag_that_moved_after_verification(pg, clean, tmp_path, repo):
    r, sha = repo
    (r / "a.txt").write_text("two")
    git(r, "commit", "-q", "-am", "second")
    git(r, "tag", "-f", "-a", "v0.7.0", "-m", "moved")
    w, _ = make(pg, tmp_path, repo, FakeGitHub(sha))                # GitHub said sha; the remote now serves another
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "failed"


def test_daily_check_queues_only_newer_unknown_release_tags(pg, clean, tmp_path, repo):
    _, sha = repo
    gh = FakeGitHub(sha, tags=["v0.5.5", "v0.6.0", "v0.6.1", "v0.7.0", "rehearsal-1", "v1.0.0-rc1"])
    w, _ = make(pg, tmp_path, repo, gh)
    w.daily_check()
    tags = sorted(r["tag"] for r in clean.execute("SELECT tag FROM release_requests").fetchall())
    assert tags == ["v0.6.1", "v0.7.0"]
    w.daily_check()                                                 # not due again within 24 hours
    assert clean.execute("SELECT count(*) AS n FROM scheduler_state").fetchone()["n"] == 1


def test_interrupted_claim_is_failed_not_run_again_blindly(pg, clean, tmp_path, repo):
    w, _ = make(pg, tmp_path, repo, FakeGitHub(None))
    queue(clean)
    clean.execute("UPDATE release_requests SET status='claimed'")
    assert w.store.fail_interrupted() == ["v0.7.0"]
    assert status(clean) == {"status": "failed", "detail": "interrupted by a restart"}


def test_github_client_reads_annotated_and_lightweight_tags():
    def handler(req):
        p = req.url.path
        if p.endswith("/git/ref/tags/v1.0.0"):
            return httpx.Response(200, json={"object": {"type": "tag", "sha": "t" * 40}})
        if p.endswith("/git/tags/" + "t" * 40):
            return httpx.Response(200, json={"message": "Hello\nbody", "object": {"type": "commit", "sha": "c" * 40}})
        if p.endswith("/git/ref/tags/v1.0.1"):
            return httpx.Response(200, json={"object": {"type": "commit", "sha": "d" * 40}})
        if p.endswith("/compare/" + "c" * 40 + "...main"):
            return httpx.Response(200, json={"status": "ahead"})
        return httpx.Response(404)

    gh = GitHub("x/y", "tok", httpx.Client(transport=httpx.MockTransport(handler)))
    assert gh.tag_info("v1.0.0") == TagInfo("c" * 40, True, "Hello")
    assert gh.tag_info("v1.0.1") == TagInfo("d" * 40, False, "")
    assert gh.tag_info("v9.9.9") is None
    assert gh.is_on_branch("c" * 40, "main") is True


def test_failed_daily_check_backs_off_and_alerts_once(pg, clean, tmp_path, repo):
    _, sha = repo
    now = [0.0]

    def down():
        raise httpx.ConnectError("down")

    w, sink = make(pg, tmp_path, repo, FakeGitHub(sha), live=down)
    w._clock = lambda: now[0]
    for _ in range(5):
        w.daily_check()
    assert len(sink.msgs) == 1                                      # not every poll
    now[0] += 3601
    w.daily_check()
    assert len(sink.msgs) == 1                                      # tried again, still one alert for the episode


def test_failed_pipeline_rejects_with_the_last_lines(pg, clean, tmp_path, repo):
    _, sha = repo
    answer = {"kind": "failed", "reason": "Tests failed", "tail": ["--- FAIL: TestX", "FAIL encrypinv/tests/core"],
              "steps": [{"name": "Tests (gofmt, go vet, go test)", "result": "failed", "took": "9s"}]}
    w, sink = make(pg, tmp_path, repo, FakeGitHub(sha), builder=FakeBuilder(answer))
    queue(clean, sha=sha)
    w.run_once()
    got = status(clean)
    assert got["status"] == "rejected" and "Tests failed" in got["detail"] and "FAIL: TestX" in got["detail"]
    assert any(m["channel"] == "alerts" and "FAIL: TestX" in m["message"] for m in sink.msgs)


@pytest.mark.parametrize("builder", [
    FakeBuilder({"kind": "error", "reason": "could not fetch the live data", "steps": [], "tail": []}),
    FakeBuilder(error=httpx.ConnectError("down")),
])
def test_builder_trouble_is_retryable_not_final(pg, clean, tmp_path, repo, builder):
    _, sha = repo
    w, _ = make(pg, tmp_path, repo, FakeGitHub(sha), builder=builder)
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "failed"


def test_a_tag_without_a_message_is_rejected_before_building(pg, clean, tmp_path, repo):
    _, sha = repo
    builder = FakeBuilder()
    w, _ = make(pg, tmp_path, repo, FakeGitHub(sha, note=""), builder=builder)
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "rejected" and builder.calls == []


def test_failed_deploy_is_failed_with_the_rollback_in_the_alert(pg, clean, tmp_path, repo):
    _, sha = repo
    answer = {"kind": "failed", "reason": "Live check failed", "rolled_back": True, "tail": ["live check: 404"], "steps": []}
    publisher = FakePublisher(release=answer)
    signer = FakeSigner()
    w, sink = make(pg, tmp_path, repo, FakeGitHub(sha), signer=signer, publisher=publisher)
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "failed"
    assert [c[0] for c in publisher.calls] == ["release"]                                  # never exports a release that failed
    assert signer.revoked == ["g" * 30]
    assert any("put back" in m["message"] and "live check: 404" in m["message"] for m in sink.msgs)


def test_unknown_state_after_a_publisher_error_is_flagged(pg, clean, tmp_path, repo):
    _, sha = repo
    publisher = FakePublisher(release={"kind": "error", "reason": "took too long", "steps": [], "tail": []})
    w, sink = make(pg, tmp_path, repo, FakeGitHub(sha), publisher=publisher)
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "failed" and any("live state is unknown" in m["message"] for m in sink.msgs)


def test_signer_down_means_nothing_is_published(pg, clean, tmp_path, repo):
    _, sha = repo
    publisher = FakePublisher()
    w, _ = make(pg, tmp_path, repo, FakeGitHub(sha), signer=FakeSigner(error=httpx.ConnectError("down")), publisher=publisher)
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "failed" and publisher.calls == []


def test_failed_export_leaves_the_release_deployed_and_the_daily_check_retries_it(pg, clean, tmp_path, repo):
    _, sha = repo
    publisher = FakePublisher(export={"kind": "failed", "reason": "push refused", "steps": [], "tail": []})
    w, sink = make(pg, tmp_path, repo, FakeGitHub(sha), publisher=publisher)
    queue(clean, sha=sha)
    w.run_once()
    assert status(clean)["status"] == "deployed"
    assert any("export failed" in m["message"] for m in sink.msgs)
    publisher.export_answer = {"kind": "passed", "reason": "", "tail": [], "steps": []}
    clean.execute("DELETE FROM scheduler_state")                                           # the daily check is due again
    w.daily_check()
    assert status(clean)["status"] == "published"


def test_a_failing_release_is_retried_only_a_few_times(pg, clean, tmp_path, repo):
    _, sha = repo
    w, _ = make(pg, tmp_path, repo, FakeGitHub(sha), publisher=FakePublisher(release={"kind": "failed", "reason": "x", "steps": [], "tail": []}))
    queue(clean, sha=sha)
    for _ in range(5):
        clean.execute("DELETE FROM scheduler_state")
        w.run_once()
    row = clean.execute("SELECT status, attempts FROM release_requests").fetchone()
    assert row == {"status": "failed", "attempts": 3}


def test_old_checkouts_are_pruned_but_a_waiting_export_keeps_its_own(pg, clean, tmp_path, repo):
    import os
    import time
    w, _ = make(pg, tmp_path, repo, FakeGitHub(None))
    work = tmp_path / "work"
    old, kept, new = work / "v0.1.0-aaaaaaaaaaaa", work / "v0.2.0-bbbbbbbbbbbb", work / "v0.3.0-cccccccccccc"
    for d in (old, kept, new):
        d.mkdir(parents=True)
    ancient = time.time() - 30 * 24 * 3600
    os.utime(old, (ancient, ancient))
    os.utime(kept, (ancient, ancient))
    queue(clean, tag="v0.2.0")
    clean.execute("UPDATE release_requests SET status='deployed', checkout='v0.2.0-bbbbbbbbbbbb'")
    w.prune_checkouts()
    assert not old.exists() and kept.exists() and new.exists()
