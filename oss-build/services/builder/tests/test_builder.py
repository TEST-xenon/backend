import base64
import json
import subprocess
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from builder.app import create_app
from builder.runner import Runner, judge, parse_steps
from builder.seed import seed_site

GOOD_LOG = """2026-12-28T08:00:00Z  release 0.7.0: start (dry-run=true)
2026-12-28T08:00:01Z  == Commit checks (on main, tagged, clean tree, signing key present)
2026-12-28T08:00:01Z  == Commit checks (on main, tagged, clean tree, signing key present): ok (0s)
2026-12-28T08:00:02Z  == Address and version checks (the apps look here, the version is higher than the live one): ok (1s)
2026-12-28T08:03:02Z  == Tests (gofmt, go vet, go test): ok (180s)
2026-12-28T08:04:02Z  == Build 6 platforms, sign release.json: ok (60s)
2026-12-28T08:04:12Z  == Verify signatures, file hashes and data, like an app would: ok (10s)
2026-12-28T08:04:12Z  dry run finished: staging is built and verified, nothing was deployed
"""


def test_a_complete_log_passes():
    res = judge(0, GOOD_LOG)
    assert res.kind == "passed" and [s["result"] for s in res.steps] == ["ok"] * 5


def test_failed_step_exit_code_missing_step_and_rehearsal_warning_all_fail():
    bad = GOOD_LOG.replace("Tests (gofmt, go vet, go test): ok (180s)", "Tests (gofmt, go vet, go test): failed (9s)")
    assert judge(1, bad).reason.startswith("Tests") and judge(1, bad).kind == "failed"
    assert judge(1, GOOD_LOG).kind == "failed"
    short = "\n".join(GOOD_LOG.splitlines()[:5])
    assert "did not finish" in judge(0, short).reason
    warned = GOOD_LOG + "2026-12-28T08:04:13Z  warning (rehearsal): placeholder left in README\n"
    assert judge(0, warned).kind == "failed"


def test_parse_steps_ignores_other_lines():
    assert len(parse_steps(GOOD_LOG)) == 5


def make_runner(tmp_path, run, seed=None, key=None):
    work, state = tmp_path / "work", tmp_path / "state"
    (work / "v0.7.0-aaaaaaaaaaaa").mkdir(parents=True)
    (work / "v0.7.0-aaaaaaaaaaaa" / "go.mod").write_text("module x")
    return Runner(state, work, "https://live.test", run=run,
                  seed=seed or (lambda base, site: site.mkdir(parents=True)),
                  make_key=key or (lambda d: (d / "k.pem", "ab" * 32))), state


def fake_run(calls, publish_log=GOOD_LOG, code=0):
    def run(argv, **kw):
        calls.append((argv, kw))
        if argv[0] == "go":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=code, stdout=publish_log, stderr="")
    return run


def test_dry_run_passes_cleans_up_and_gives_the_child_no_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-leak")
    monkeypatch.setenv("DB_PASSWORD", "must-not-leak")
    calls = []
    runner, state = make_runner(tmp_path, fake_run(calls))
    res = runner.dry_run("v0.7.0-aaaaaaaaaaaa", "0.7.0", "Notes")
    assert res.ok
    argv, kw = calls[-1]
    assert argv[1:] == ["release", "-version", "0.7.0", "-summary", "Notes", "-dry-run"]
    assert "-dry-run" in argv and "-skip-gates" not in argv
    assert "must-not-leak" not in json.dumps(kw["env"])
    assert kw["env"]["PUBLISH_REHEARSAL"] == "1" and kw["env"]["PUBLISH_EXTRA_KEYS"] == "ab" * 32
    assert kw["env"]["GOTOOLCHAIN"] == "local" and kw["cwd"].name == "src"
    assert not (state / "scratch").exists() and not (state / "keys").exists()      # copy and key are gone


def test_failure_modes(tmp_path):
    runner, _ = make_runner(tmp_path, fake_run([], code=1))
    assert runner.dry_run("v0.7.0-aaaaaaaaaaaa", "0.7.0", "x").kind == "failed"
    assert runner.dry_run("v0.7.0-bbbbbbbbbbbb", "0.7.0", "x").kind == "error"                # no such checkout

    def seed_fails(base, site):
        raise httpx.ConnectError("down")

    runner, _ = make_runner(tmp_path / "b", fake_run([]), seed=seed_fails)
    assert runner.dry_run("v0.7.0-aaaaaaaaaaaa", "0.7.0", "x").kind == "error"

    def too_slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 1)

    runner, _ = make_runner(tmp_path / "c", too_slow)
    assert runner.dry_run("v0.7.0-aaaaaaaaaaaa", "0.7.0", "x").kind == "error"


def test_seed_downloads_release_manifest_and_named_bundle(tmp_path):
    payload = base64.b64encode(json.dumps({"bundle": {"name": "knowledge-1.json"}}).encode()).decode()
    files = {"/release.json": b"{}", "/data/manifest.json": json.dumps({"payload": payload}).encode(),
             "/data/knowledge-1.json": b"[]"}
    client = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, content=files[r.url.path]) if r.url.path in files else httpx.Response(404)))
    seed_site("https://live.test/", tmp_path / "site", client)
    assert sorted(p.relative_to(tmp_path / "site").as_posix() for p in (tmp_path / "site").rglob("*") if p.is_file()) == [
        "data/knowledge-1.json", "data/manifest.json", "release.json"]


def test_seed_refuses_odd_bundle_name(tmp_path):
    payload = base64.b64encode(json.dumps({"bundle": {"name": "../../etc/x"}}).encode()).decode()
    client = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, content=json.dumps({"payload": payload}).encode())))
    with pytest.raises(ValueError):
        seed_site("https://live.test", tmp_path / "site", client)


def test_api_validates_input_and_answers_busy(tmp_path):
    runner, _ = make_runner(tmp_path, fake_run([]))
    api = TestClient(create_app(runner))
    ok = {"checkout": "v0.7.0-aaaaaaaaaaaa", "version": "0.7.0", "summary": "Notes"}
    assert api.post("/run", json=ok).json()["kind"] == "passed"
    for bad in ({**ok, "checkout": "../../etc"}, {**ok, "version": "0.7"}, {**ok, "summary": "a\nb"}, {**ok, "summary": ""}):
        assert api.post("/run", json=bad).status_code == 422
    assert api.get("/openapi.json").status_code == 404
