"""Tests for hardened fetcher SSRF/git/checkout controls and analyzer isolation."""
from __future__ import annotations

import os
from pathlib import Path
import sys
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
FETCHER_DIR = ROOT / "services" / "fetcher"
ANALYZER_DIR = ROOT / "services" / "analyzer"
for path in (FETCHER_DIR, ANALYZER_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from mcp_analyzer.isolation import (  # noqa: E402
    IsolationError,
    build_isolated_env,
    build_scan_argv,
    cleanup_job_dir,
    enforce_evidence_integrity,
    resolve_job_source,
    run_isolated_process,
    sanitize_untrusted_text,
)
from mcp_fetcher.github_fetch import (  # noqa: E402
    FetchSecurityError,
    build_clone_url,
    build_fetch_commit_argv,
    build_ls_remote_argv,
    hardened_git_env,
    is_allowed_public_ip,
    is_github_fetch_enabled,
    redact_token,
    sanitize_and_verify_checkout,
)
import mcp_fetcher.app as fetcher_app  # noqa: E402


def test_github_fetch_gate_defaults_off() -> None:
    assert is_github_fetch_enabled({}) is False
    assert is_github_fetch_enabled({"GITHUB_FETCH_ENABLED": "false"}) is False
    assert is_github_fetch_enabled({"GITHUB_FETCH_ENABLED": "true"}) is True


def test_public_repository_check_uses_anonymous_git(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fetcher_app, "is_github_fetch_enabled", lambda: True)
    monkeypatch.setattr(fetcher_app, "_verify_github_dns_public", lambda: None)
    seen = []

    def fake_git(argv, *, timeout_seconds, tmp_dir, token):
        seen.append((argv, token))
        return SimpleNamespace(returncode=0, stdout="a" * 40 + "\tHEAD\n")

    monkeypatch.setattr(fetcher_app, "_run_git_with_optional_token", fake_git)
    req = fetcher_app.PublicRepoRequest(owner="acme", repo="public-repo")
    assert fetcher_app.check_public(req) == {"public": True}
    assert seen[0][1] is None
    assert "https://github.com/acme/public-repo.git" in seen[0][0]

    monkeypatch.setattr(fetcher_app, "_run_git_with_optional_token", lambda *args, **kwargs: SimpleNamespace(returncode=128, stdout=""))
    with pytest.raises(HTTPException) as exc:
        fetcher_app.check_public(req)
    assert exc.value.status_code == 404


@pytest.mark.parametrize(
    ("ip", "allowed"),
    [
        ("140.82.121.4", True),  # public GitHub IP
        ("127.0.0.1", False),
        ("10.0.0.1", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("169.254.169.254", False),  # cloud metadata
        ("0.0.0.0", False),
        ("::1", False),
        ("fe80::1", False),
        ("fc00::1", False),
        ("::ffff:169.254.169.254", False),
        ("not-an-ip", False),
    ],
)
def test_ssrf_public_ip_filter(ip: str, allowed: bool) -> None:
    assert is_allowed_public_ip(ip) is allowed


def test_git_argv_env_and_redaction(tmp_path: Path) -> None:
    sha = "a" * 40
    assert build_clone_url("octocat", "hello-world") == "https://github.com/octocat/hello-world.git"
    with pytest.raises(FetchSecurityError):
        build_clone_url("-bad", "repo")
    with pytest.raises(FetchSecurityError):
        build_clone_url("octocat", "repo.git")

    fetch_argv = build_fetch_commit_argv(owner="octocat", repo="hello-world", commit_sha=sha, dest_dir=tmp_path)
    assert "http.followRedirects=false" in fetch_argv
    assert "core.symlinks=false" in fetch_argv
    assert "core.hooksPath=/dev/null" in fetch_argv
    assert "fetch.fsckObjects=true" in fetch_argv
    assert "protocol.allow=never" in fetch_argv
    assert sha in fetch_argv

    ls_argv = build_ls_remote_argv(owner="octocat", repo="hello-world", ref="main")
    assert "ls-remote" in ls_argv

    env = hardened_git_env(tmp_path)
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_ASKPASS"] == "/bin/false"
    assert redact_token("error for ghs_secret123 here", "ghs_secret123") == "error for [REDACTED] here"


def test_checkout_strips_git_and_enforces_caps(tmp_path: Path) -> None:
    checkout = tmp_path / "src"
    checkout.mkdir()
    (checkout / ".git").mkdir()
    (checkout / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (checkout / "app.py").write_bytes(b"import hashlib\n")

    count, size = sanitize_and_verify_checkout(checkout, max_files=10, max_bytes=1024)
    assert not (checkout / ".git").exists()
    assert count == 1
    assert size == len(b"import hashlib\n")

    with pytest.raises(FetchSecurityError) as exc:
        sanitize_and_verify_checkout(checkout, max_files=0, max_bytes=1024)
    assert exc.value.code == "repository_too_large"

    with pytest.raises(FetchSecurityError) as exc:
        sanitize_and_verify_checkout(checkout, max_files=10, max_bytes=4)
    assert exc.value.code == "repository_too_large"


def test_analyzer_isolation_and_evidence_integrity(tmp_path: Path) -> None:
    job_id = str(uuid4())
    src = tmp_path / job_id / "src"
    src.mkdir(parents=True)
    resolved = resolve_job_source(tmp_path, job_id)
    assert resolved == src

    with pytest.raises(IsolationError):
        resolve_job_source(tmp_path, str(uuid4()))

    argv = build_scan_argv(scanner_path="/app/scanner", source_dir=src, output_file=tmp_path / "out.json")
    for flag in ("--offline", "--no-git", "--no-ignore", "--no-config", "--no-suppress"):
        assert flag in argv
    assert "--verify-with" not in argv
    assert "--evidence-dir" not in argv

    env = build_isolated_env(tmp_path)
    assert env["ENCRYP_OFFLINE"] == "1"
    assert not any(k.startswith(("GITHUB_", "AUTH0_", "SUPABASE_", "DB_", "SIGNER_")) for k in env)

    enforce_evidence_integrity([{"evidence": "mentioned"}, {"evidence": "called"}, {"evidence": "implemented"}])
    with pytest.raises(IsolationError) as exc:
        enforce_evidence_integrity([{"evidence": "verified"}])
    assert exc.value.code == "untrusted_verified_claim"

    assert sanitize_untrusted_text("a\x00\u202eb\u2066c\n", 10) == "abc"

    cleanup_job_dir(tmp_path, job_id)
    assert not (tmp_path / job_id).exists()


def test_run_isolated_process_and_timeout(tmp_path: Path) -> None:
    env = build_isolated_env(tmp_path)
    ok = run_isolated_process(
        [sys.executable, "-c", "print('hello-isolated')"],
        env=env,
        timeout_seconds=10,
    )
    assert ok.returncode == 0
    assert ok.stdout.strip() == "hello-isolated"

    with pytest.raises(IsolationError) as exc:
        run_isolated_process(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            env=env,
            timeout_seconds=1,
        )
    assert exc.value.code == "scan_timed_out"


def test_fetcher_cleanup_and_symlink_blocking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setattr(fetcher_app, "WORK", work)
    client = TestClient(fetcher_app.app)

    jid = str(uuid4())
    job_dir = work / jid
    (job_dir / "src").mkdir(parents=True)
    (job_dir / "src" / "a.py").write_text("import ssl\n", encoding="utf-8")

    # Path traversal cleanup is rejected with 400.
    assert client.delete("/jobs/not-a-uuid").status_code == 400

    # Valid job cleanup removes checkout cleanly.
    resp = client.delete(f"/jobs/{jid}")
    assert resp.status_code == 200
    assert resp.json() == {"deleted": True}
    assert not job_dir.exists()

    # Non-regular symlink or escaping files are stripped/rejected.
    checkout = tmp_path / "sym-src"
    checkout.mkdir()
    (checkout / "good.py").write_text("x = 1\n", encoding="utf-8")
    link = checkout / "evil_link"
    try:
        link.symlink_to(tmp_path / "outside")
    except OSError:
        pytest.skip("symlinks unavailable on this Windows environment")
    count, _ = sanitize_and_verify_checkout(checkout, max_files=10, max_bytes=1024)
    assert count == 1
    assert not link.exists()


def test_fetcher_sample_endpoints_blocked_in_production(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    monkeypatch.setenv("ENCRYPP_ENV", "production")
    monkeypatch.setattr(fetcher_app, "SAMPLES", tmp_path)
    monkeypatch.setattr(fetcher_app, "WORK", tmp_path)
    client = TestClient(fetcher_app.app)

    assert client.get("/samples").status_code == 403
    assert client.post("/copy-sample", json={"job_id": str(uuid4()), "sample": "python"}).status_code == 403


def test_public_repository_check_transient_errors_return_503(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fetcher_app, "_verify_github_dns_public", lambda: None)
    req = fetcher_app.PublicRepoRequest(owner="acme", repo="busy-repo")

    def raise_blocking(*_args, **_kwargs):
        raise BlockingIOError(11, "Resource temporarily unavailable")

    monkeypatch.setattr(fetcher_app, "_run_git_with_optional_token", raise_blocking)
    with pytest.raises(HTTPException) as exc:
        fetcher_app.check_public(req)
    assert exc.value.status_code == 503
    assert exc.value.detail == "public_check_unavailable"

    monkeypatch.setattr(
        fetcher_app,
        "_run_git_with_optional_token",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=128, stdout="", stderr="fatal: unable to fork"),
    )
    with pytest.raises(HTTPException) as exc2:
        fetcher_app.check_public(req)
    assert exc2.value.status_code == 503
    assert exc2.value.detail == "public_check_unavailable"



