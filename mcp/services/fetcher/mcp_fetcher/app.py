from pathlib import Path
from typing import Any
from uuid import UUID
import asyncio
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading

import anyio
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from mcp_fetcher.github_fetch import (
    DEFAULT_FETCH_TIMEOUT_SECONDS,
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_FILES,
    FetchSecurityError,
    build_fetch_commit_argv,
    build_ls_remote_argv,
    hardened_git_env,
    is_allowed_public_ip,
    is_github_fetch_enabled,
    redact_token,
    sanitize_and_verify_checkout,
    validate_commit_sha,
    validate_ref,
)

MAX_CONFIGURABLE_FILES = DEFAULT_MAX_FILES
MAX_CONFIGURABLE_BYTES = DEFAULT_MAX_BYTES
DEFAULT_HOSTED_MAX_FILES = 50_000
DEFAULT_HOSTED_MAX_BYTES = 256 * 1024 * 1024  # 256 MiB per-job checkout cap
_UUID_RE = re.compile(r"^[0-9a-f-]{36}$")

app = FastAPI(docs_url=None, redoc_url=None)
WORK = Path(os.environ.get("WORK_ROOT", "/work"))
SAMPLES = Path(os.environ.get("SAMPLE_ROOT", "/samples"))


def _configured_max_files() -> int:
    try:
        val = int(os.environ.get("FETCH_MAX_FILES", str(DEFAULT_HOSTED_MAX_FILES)))
    except ValueError:
        return DEFAULT_HOSTED_MAX_FILES
    return max(1, min(MAX_CONFIGURABLE_FILES, val))


def _configured_max_bytes() -> int:
    try:
        val = int(os.environ.get("FETCH_MAX_BYTES", str(DEFAULT_HOSTED_MAX_BYTES)))
    except ValueError:
        return DEFAULT_HOSTED_MAX_BYTES
    return max(1024, min(MAX_CONFIGURABLE_BYTES, val))


class CopyRequest(BaseModel):
    job_id: UUID
    sample: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,39}$")


class GitHubFetchRequest(BaseModel):
    job_id: UUID
    owner: str = Field(min_length=1, max_length=39)
    repo: str = Field(min_length=1, max_length=100)
    commit_sha: str | None = Field(default=None, min_length=40, max_length=40)
    ref: str | None = Field(default=None, min_length=1, max_length=200)
    token: str | None = Field(default=None, max_length=256)
    max_files: int = Field(default_factory=lambda: _configured_max_files(), ge=1, le=DEFAULT_MAX_FILES)
    max_bytes: int = Field(default_factory=lambda: _configured_max_bytes(), ge=1, le=DEFAULT_MAX_BYTES)
    timeout_seconds: int = Field(default=DEFAULT_FETCH_TIMEOUT_SECONDS, ge=5, le=300)


class PublicRepoRequest(BaseModel):
    owner: str = Field(min_length=1, max_length=39)
    repo: str = Field(min_length=1, max_length=100)


_PUBLIC_CHECK_SEMAPHORE = threading.BoundedSemaphore(4)
_ASYNC_CHECK_SEMAPHORE: asyncio.Semaphore | None = None
_ASYNC_INFLIGHT: dict[tuple[str, str], asyncio.Future[dict[str, bool]]] = {}
_INFLIGHT_LOCK = threading.Lock()
_INFLIGHT_PUBLIC_CHECKS: dict[tuple[str, str], tuple[threading.Event, dict[str, Any]]] = {}
_NOT_PUBLIC_GIT_ERRORS = (
    "repository not found",
    "could not read username",
    "terminal prompts disabled",
    "authentication failed",
    "does not appear to be a git repository",
    "returned error: 403",
    "returned error: 404",
)


def _verify_github_dns_public() -> None:
    """Resolve github.com and require every returned IP to be globally routable public."""
    try:
        infos = socket.getaddrinfo("github.com", 443, type=socket.SOCK_STREAM)
    except OSError:
        raise FetchSecurityError("dns_failed", "Could not resolve github.com.") from None
    if not infos:
        raise FetchSecurityError("dns_failed", "github.com resolved to no addresses.")
    for info in infos:
        ip = info[4][0]
        if not is_allowed_public_ip(ip):
            raise FetchSecurityError("ssrf_blocked", "Resolved address is not an allowed public IP.")


def _run_git_with_optional_token(
    argv: list[str],
    *,
    timeout_seconds: int,
    tmp_dir: Path,
    token: str | None,
) -> subprocess.CompletedProcess[str]:
    env = hardened_git_env(tmp_dir)
    if token:
        # Provide credentials via a transient, non-logged askpass script (never in URL/argv).
        askpass = tmp_dir / "askpass.sh"
        askpass.write_text(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  *Username*) printf '%s\\n' 'x-access-token' ;;\n"
            "  *) printf '%s\\n' \"$ENCRYP_GH_TOKEN\" ;;\n"
            "esac\n",
            encoding="ascii",
        )
        os.chmod(askpass, 0o700)
        env["GIT_ASKPASS"] = str(askpass)
        env["ENCRYP_GH_TOKEN"] = token
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
        env=env,
    )


@app.get("/healthz")
def healthz() -> dict[str, object]:
    return {"status": "ok", "github_fetch_enabled": is_github_fetch_enabled()}


@app.get("/samples")
def samples() -> dict[str, list[str]]:
    if os.environ.get("ENCRYPP_ENV", "local").strip().lower() in ("production", "hosted", "staging"):
        raise HTTPException(403, "sample_disabled")
    return {"samples": sorted(p.name for p in SAMPLES.iterdir() if p.is_dir() and not p.is_symlink())}


@app.post("/copy-sample")
def copy_sample(req: CopyRequest) -> dict[str, str]:
    if os.environ.get("ENCRYPP_ENV", "local").strip().lower() in ("production", "hosted", "staging"):
        raise HTTPException(403, "sample_disabled")
    source = SAMPLES / req.sample
    if not source.is_dir() or source.is_symlink():
        raise HTTPException(404, "sample_not_found")
    root = WORK.resolve()
    destination = WORK / str(req.job_id) / "src"
    if destination.exists() or destination.parent.is_symlink():
        raise HTTPException(409, "job_exists")
    destination.parent.mkdir(mode=0o700)
    try:
        destination.resolve().relative_to(root)
    except ValueError:
        shutil.rmtree(destination.parent, ignore_errors=True)
        raise HTTPException(400, "path_escape") from None

    def reject_links(folder: str, names: list[str]) -> list[str]:
        return [name for name in names if (Path(folder) / name).is_symlink()]

    try:
        shutil.copytree(source, destination, ignore=reject_links)
    except Exception:
        shutil.rmtree(destination.parent, ignore_errors=True)
        raise HTTPException(500, "copy_failed") from None
    return {"status": "copied"}


def check_public(req: PublicRepoRequest) -> dict[str, bool]:
    """Confirm a canonical GitHub repository is anonymously readable.

    Git runs without ambient credentials or a token (ls-remote only; no clone
    or /work checkout). Intentionally stays available even when Oracle-hosted
    cloning (GITHUB_FETCH_ENABLED=false) is off so paired-device GitHub jobs
    can still validate public visibility. Concurrent checks for the same
    repository share the in-flight probe (no post-completion caching) and
    subprocess concurrency is bounded to stay safely below container pids_limit.
    """
    key = (req.owner.lower(), req.repo.lower())
    owner_exec = False
    with _INFLIGHT_LOCK:
        entry = _INFLIGHT_PUBLIC_CHECKS.get(key)
        if entry is None:
            entry = (threading.Event(), {})
            _INFLIGHT_PUBLIC_CHECKS[key] = entry
            owner_exec = True
    done_event, outcome = entry
    if not owner_exec:
        done_event.wait(timeout=35)
        if "result" in outcome:
            return outcome["result"]
        if "exc" in outcome:
            raise outcome["exc"]
        raise HTTPException(503, "public_check_unavailable")

    try:
        _verify_github_dns_public()
        argv = build_ls_remote_argv(owner=req.owner, repo=req.repo)
        with _PUBLIC_CHECK_SEMAPHORE:
            with tempfile.TemporaryDirectory() as tmp:
                result = _run_git_with_optional_token(
                    argv, timeout_seconds=30, tmp_dir=Path(tmp), token=None,
                )
        if result.returncode != 0 or not result.stdout.strip():
            stderr_raw = getattr(result, "stderr", "") or ""
            stderr_lower = stderr_raw.lower()
            if not stderr_lower or any(marker in stderr_lower for marker in _NOT_PUBLIC_GIT_ERRORS):
                raise HTTPException(404, "repository_not_public")
            raise HTTPException(503, "public_check_unavailable")
        sha = result.stdout.splitlines()[0].split("\t", 1)[0].strip()
        validate_commit_sha(sha)
        res = {"public": True}
        outcome["result"] = res
        return res
    except HTTPException as exc:
        outcome["exc"] = exc
        raise
    except FetchSecurityError as exc:
        http_exc = HTTPException(422, "invalid_input") if exc.code == "invalid_input" else HTTPException(503, "public_check_unavailable")
        outcome["exc"] = http_exc
        raise http_exc from None
    except (subprocess.TimeoutExpired, OSError):
        http_exc = HTTPException(503, "public_check_unavailable")
        outcome["exc"] = http_exc
        raise http_exc from None
    finally:
        with _INFLIGHT_LOCK:
            if _INFLIGHT_PUBLIC_CHECKS.get(key) is entry:
                _INFLIGHT_PUBLIC_CHECKS.pop(key, None)
        done_event.set()


@app.post("/check-public")
async def check_public_endpoint(req: PublicRepoRequest) -> dict[str, bool]:
    """Bounded async wrapper so queued concurrent checks do not spawn extra OS threads."""
    global _ASYNC_CHECK_SEMAPHORE
    if _ASYNC_CHECK_SEMAPHORE is None:
        _ASYNC_CHECK_SEMAPHORE = asyncio.Semaphore(4)
    key = (req.owner.lower(), req.repo.lower())
    existing = _ASYNC_INFLIGHT.get(key)
    if existing is not None:
        return await asyncio.shield(existing)
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[dict[str, bool]] = loop.create_future()
    _ASYNC_INFLIGHT[key] = fut
    try:
        async with _ASYNC_CHECK_SEMAPHORE:
            res = await anyio.to_thread.run_sync(check_public, req)
        if not fut.done():
            fut.set_result(res)
        return res
    except BaseException as exc:
        if not fut.done():
            fut.set_exception(exc)
        raise
    finally:
        if _ASYNC_INFLIGHT.get(key) is fut:
            _ASYNC_INFLIGHT.pop(key, None)


@app.post("/fetch-github")
def fetch_github(req: GitHubFetchRequest) -> dict[str, object]:
    """Restricted exact-commit GitHub fetch endpoint.

    Strictly disabled unless ``GITHUB_FETCH_ENABLED=true`` is set after host
    isolation and egress firewall controls are verified.
    """
    if not is_github_fetch_enabled():
        raise HTTPException(403, "github_fetch_disabled")

    if req.commit_sha is not None and req.ref is not None:
        raise HTTPException(422, "specify_commit_or_ref_not_both")

    root = WORK.resolve()
    job_dir = WORK / str(req.job_id)
    destination = job_dir / "src"
    if destination.exists() or job_dir.is_symlink():
        raise HTTPException(409, "job_exists")

    try:
        _verify_github_dns_public()
        if req.commit_sha is not None:
            resolved_sha = validate_commit_sha(req.commit_sha)
        else:
            target_ref = validate_ref(req.ref) if req.ref else "HEAD"
            ls_argv = build_ls_remote_argv(owner=req.owner, repo=req.repo, ref=target_ref)
            with tempfile.TemporaryDirectory() as tmp:
                ls_res = _run_git_with_optional_token(
                    ls_argv,
                    timeout_seconds=min(30, req.timeout_seconds),
                    tmp_dir=Path(tmp),
                    token=req.token,
                )
            if ls_res.returncode != 0 or not ls_res.stdout.strip():
                raise FetchSecurityError("ref_resolution_failed", redact_token("Could not resolve GitHub ref.", req.token))
            first_line = ls_res.stdout.splitlines()[0].strip()
            candidate_sha = first_line.split("\t", 1)[0].strip()
            resolved_sha = validate_commit_sha(candidate_sha)

        job_dir.mkdir(mode=0o700)
        destination.mkdir(mode=0o700)
        destination.resolve().relative_to(root)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            init_res = _run_git_with_optional_token(
                ["git", "init", "-q", str(destination)],
                timeout_seconds=15,
                tmp_dir=tmp_path,
                token=None,
            )
            if init_res.returncode != 0:
                raise FetchSecurityError("git_init_failed", "Could not initialize isolated checkout.")
            fetch_argv = build_fetch_commit_argv(
                owner=req.owner,
                repo=req.repo,
                commit_sha=resolved_sha,
                dest_dir=destination,
            )
            fetch_res = _run_git_with_optional_token(
                fetch_argv,
                timeout_seconds=req.timeout_seconds,
                tmp_dir=tmp_path,
                token=req.token,
            )
            if fetch_res.returncode != 0:
                raise FetchSecurityError("fetch_failed", redact_token("GitHub fetch failed.", req.token))
            checkout_res = _run_git_with_optional_token(
                ["git", "-C", str(destination), "checkout", "--detach", "--force", resolved_sha],
                timeout_seconds=30,
                tmp_dir=tmp_path,
                token=None,
            )
            if checkout_res.returncode != 0:
                raise FetchSecurityError("checkout_failed", "Could not check out requested commit.")

        files_seen, bytes_seen = sanitize_and_verify_checkout(
            destination,
            max_files=min(req.max_files, _configured_max_files()),
            max_bytes=min(req.max_bytes, _configured_max_bytes()),
        )
        return {
            "status": "fetched",
            "commit": resolved_sha,
            "files": files_seen,
            "bytes": bytes_seen,
        }
    except FetchSecurityError as exc:
        shutil.rmtree(job_dir, ignore_errors=True)
        status_map = {
            "invalid_input": 422,
            "invalid_commit": 422,
            "invalid_ref": 422,
            "repository_too_large": 413,
            "ssrf_blocked": 403,
            "path_escape": 400,
        }
        raise HTTPException(status_map.get(exc.code, 502), exc.code) from None
    except subprocess.TimeoutExpired:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(504, "fetch_timed_out") from None
    except Exception:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(500, "fetch_failed") from None


@app.delete("/jobs/{job_id}")
def cleanup_job(job_id: str) -> dict[str, bool]:
    """Delete a job checkout directory strictly confined under ``WORK``."""
    try:
        parsed = str(UUID(job_id))
    except ValueError:
        raise HTTPException(400, "invalid_job_id") from None
    if not _UUID_RE.fullmatch(parsed):
        raise HTTPException(400, "invalid_job_id")
    root = WORK.resolve()
    job_dir = WORK / parsed
    if job_dir.is_symlink():
        job_dir.unlink(missing_ok=True)
        return {"deleted": True}
    if job_dir.exists():
        try:
            job_dir.resolve().relative_to(root)
        except ValueError:
            raise HTTPException(400, "path_escape") from None
        shutil.rmtree(job_dir, ignore_errors=True)
    return {"deleted": True}
