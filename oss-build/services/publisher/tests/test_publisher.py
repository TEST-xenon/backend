import json
import socket
import stat
import threading
import time
from types import SimpleNamespace

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from encrypp_common.notify import Notifier
from publisher import sign_client
from publisher.app import create_app
from publisher.runner import Runner, judge_export, judge_release

LIVE = """2026-12-28T08:00:00Z  == Commit checks (on main, tagged, clean tree, signing key present): ok (0s)
2026-12-28T08:09:00Z  == Deploy to Cloudflare Pages: ok (20s)
2026-12-28T08:09:30Z  == Live check: ok (30s)
2026-12-28T08:09:31Z  done: release-0.7.0 is live
"""


def test_release_verdicts():
    assert judge_release(0, LIVE, "0.7.0").kind == "passed"
    assert judge_release(0, LIVE, "0.8.0").kind == "failed"                                    # not the release we asked for
    failed = LIVE.replace("Live check: ok", "Live check: failed").replace("done: release-0.7.0 is live",
                                                                         "Live check failed. Putting the last deployment back.")
    res = judge_release(1, failed, "0.7.0")
    assert res.kind == "failed" and res.rolled_back and res.reason.startswith("Live check")
    assert judge_release(1, "boom", "0.7.0").kind == "failed"


def test_export_verdicts():
    ok = "2026-12-28T08:00:00Z  == Prepare the public source: ok (1s)\n"
    assert judge_export(0, ok).kind == "passed"
    assert judge_export(1, ok).kind == "failed"
    assert judge_export(0, "").kind == "failed"
    assert judge_export(0, ok.replace("ok (1s)", "failed (1s)")).kind == "failed"


def make(tmp_path, calls, *, secrets=None, seeded=True, extra=None, out=LIVE, code=0):
    state, work = tmp_path / "state", tmp_path / "work"
    (work / "v0.7.0-aaaaaaaaaaaa").mkdir(parents=True)
    if seeded:
        (state / "publish-state" / "site").mkdir(parents=True)
        (state / "publish-state" / "site" / "release.json").write_text("{}")

    def run(argv, **kw):
        calls.append((argv, kw))
        if argv[0] == "go" or argv[0] == "git":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=code, stdout=out, stderr="")

    return Runner(state, work, "https://live.test", "proj", "http://signer:8080", secrets=lambda n: (secrets or {}).get(n, ""),
                  extra_env=extra, run=run, sign_client="/usr/local/bin/encrypp-sign-client"), state


def test_release_gives_the_tool_a_grant_and_no_key_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setenv("ENCRYP_SIGNING_KEY", "must-not-pass-through")
    calls = []
    runner, state = make(tmp_path, calls, secrets={"cloudflare_api_token": "cf-token"})
    res = runner.release("v0.7.0-aaaaaaaaaaaa", "0.7.0", "Notes", "grant-token-0123456789abc")
    assert res.ok
    argv, kw = calls[-1]
    assert argv[1:] == ["release", "-version", "0.7.0", "-summary", "Notes"] and "-dry-run" not in argv
    env = kw["env"]
    assert env["ENCRYP_SIGN_COMMAND"] == "/usr/local/bin/encrypp-sign-client" and env["ENCRYP_SIGN_GRANT"].startswith("grant-")
    assert "ENCRYP_SIGNING_KEY" not in env and env["CLOUDFLARE_API_TOKEN"] == "cf-token"
    assert "PUBLISH_REHEARSAL" not in env                                                      # the strict rules apply
    assert any(c[0][:4] == ["git", "-C", c[0][2], "update-ref"] for c in calls)               # local origin/main for the tool's own check
    assert not (state / "scratch").exists()


def test_release_needs_the_live_copy_and_a_checkout(tmp_path):
    runner, _ = make(tmp_path, [], seeded=False)
    assert runner.release("v0.7.0-aaaaaaaaaaaa", "0.7.0", "x", "g" * 24).kind == "error"
    runner, _ = make(tmp_path / "b", [])
    assert runner.release("v0.7.0-bbbbbbbbbbbb", "0.7.0", "x", "g" * 24).kind == "error"


def test_export_writes_a_private_key_copy_only_for_the_run(tmp_path):
    calls = []
    runner, state = make(tmp_path, calls, secrets={"public_repo_key": "-----BEGIN KEY-----\nabc\n"},
                         out="2026-12-28T08:00:00Z  == Add the release: ok (1s)\n")
    seen = {}
    real_run = runner._run

    def spying(argv, **kw):
        if "export" in argv:
            keyfile = kw["env"]["PUBLIC_REPO_KEY"]
            seen["mode"] = stat.S_IMODE(__import__("os").stat(keyfile).st_mode)
        return real_run(argv, **kw)

    runner._run = spying
    res = runner.export("v0.7.0-aaaaaaaaaaaa", "0.7.0", "git@example:x/y.git", "Release Bot", "bot@example.test")
    assert res.ok and calls[-1][1]["env"]["PUBLIC_REPO_URL"] == "git@example:x/y.git"
    assert not (state / "keys").exists()
    if __import__("os").name != "nt":
        assert seen["mode"] == 0o600


def test_api_validation_and_busy(tmp_path):
    runner, _ = make(tmp_path, [])
    api = TestClient(create_app(runner, "git@example:x/y.git", "n", "e@example.test"))
    ok = {"checkout": "v0.7.0-aaaaaaaaaaaa", "version": "0.7.0", "summary": "Notes", "grant": "g" * 24}
    assert api.post("/release", json=ok).json()["kind"] == "passed"
    for bad in ({**ok, "checkout": "../x"}, {**ok, "grant": "short"}, {**ok, "summary": "a\nb"}):
        assert api.post("/release", json=bad).status_code == 422
    assert api.get("/openapi.json").status_code == 404
    assert TestClient(create_app(runner)).post("/export", json={"checkout": ok["checkout"], "version": "0.7.0"}).json()["kind"] == "error"


# ---- the sign client against a real signer app on a real socket ------------------------------------------------------

@pytest.fixture
def signer_server():
    from signer.app import create_app as create_signer
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    notifier = Notifier("http://n", httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))))
    app = create_signer(key, "admin-secret", notifier)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}", key
    server.should_exit = True
    thread.join(timeout=5)


def test_sign_client_gets_the_public_key_and_a_signature_only_with_a_grant(signer_server, monkeypatch, capsys):
    url, key = signer_server
    monkeypatch.setenv("SIGNER_URL", url)
    sign_client.main(["pubkey"])
    from signer.keys import public_hex
    assert capsys.readouterr().out.strip() == public_hex(key)

    token = httpx.post(f"{url}/v1/grants", json={"version": "0.7.0"}, headers={"authorization": "Bearer admin-secret"}).json()["token"]
    monkeypatch.setenv("ENCRYP_SIGN_GRANT", token)
    message = b"SSHSIG" + b"".join(len(p).to_bytes(4, "big") + p for p in (b"encrypp-release", b"", b"sha512", bytes(64)))
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=__import__("io").BytesIO(message)))
    sign_client.main(["sign"])
    key.public_key().verify(bytes.fromhex(capsys.readouterr().out.strip()), message)

    monkeypatch.setenv("ENCRYP_SIGN_GRANT", "wrong-grant-wrong-grant-wrong")
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=__import__("io").BytesIO(message)))
    with pytest.raises(SystemExit) as exc:
        sign_client.main(["sign"])
    assert "401" in str(exc.value) and "wrong-grant" not in str(exc.value)


def test_sign_client_errors_are_short_and_have_no_secrets(monkeypatch):
    monkeypatch.setenv("SIGNER_URL", "http://127.0.0.1:1")
    with pytest.raises(SystemExit) as exc:
        sign_client.main(["pubkey"])
    assert "could not be reached" in str(exc.value)
    monkeypatch.delenv("ENCRYP_SIGN_GRANT", raising=False)
    with pytest.raises(SystemExit):
        sign_client.main(["sign"])
    with pytest.raises(SystemExit):
        sign_client.main(["other"])
