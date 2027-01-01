"""Per-job analyzer isolation, sanitization, and evidence-class verification."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
from typing import Any
from uuid import UUID

try:
    import resource as _posix_resource
except ImportError:  # pragma: no cover - Windows hosts lack POSIX resource module
    _posix_resource = None

ALLOWED_EVIDENCE_CLASSES = frozenset({"mentioned", "called", "implemented", "verified"})
FORBIDDEN_ENV_PREFIXES = (
    "AWS_",
    "GITHUB_",
    "GH_",
    "AUTH0_",
    "SUPABASE_",
    "DB_",
    "SIGNER_",
    "CLOUDFLARE_",
    "CF_",
    "STRIPE_",
    "PADDLE_",
    "ENCRYPP_",
)
_BIDI_CHARS = frozenset(
    "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_UUID_RE = re.compile(r"^[0-9a-f-]{36}$")


class IsolationError(Exception):
    """Raised when an analyzer job violates isolation or output integrity rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def resolve_job_source(work_root: Path, job_id: str | UUID) -> Path:
    """Resolve and strictly confine a job checkout path under ``work_root``."""
    parsed = str(UUID(str(job_id)))
    if not _UUID_RE.fullmatch(parsed):
        raise IsolationError("invalid_job_id", "Job ID must be a valid UUID.")
    root = work_root.resolve()
    job_dir = work_root / parsed
    if job_dir.is_symlink():
        raise IsolationError("path_escape", "Job directory must not be a symlink.")
    source = job_dir / "src"
    if source.is_symlink() or not source.is_dir():
        raise IsolationError("not_found", "Job source directory not found.")
    try:
        source.resolve().relative_to(root)
    except ValueError:
        raise IsolationError("path_escape", "Job source directory escaped work root.") from None
    return source


def build_isolated_env(job_tmp: Path) -> dict[str, str]:
    """Return a minimal environment with zero inherited secrets."""
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(job_tmp),
        "TMPDIR": str(job_tmp),
        "ENCRYP_OFFLINE": "1",
        "ENCRYP_NO_UPDATE_CHECK": "1",
    }
    for key in env:
        if key.startswith(FORBIDDEN_ENV_PREFIXES):
            raise IsolationError("env_leak", "Forbidden environment prefix detected.")
    return env


def build_scan_argv(
    *,
    scanner_path: str,
    source_dir: Path,
    output_file: Path,
    workers: int = 2,
) -> list[str]:
    """Build the fixed offline scanner command argv (no shell, no verify-with)."""
    if not 1 <= workers <= 4:
        raise ValueError("workers must be between 1 and 4")
    return [
        scanner_path,
        "--offline",
        "scan",
        str(source_dir),
        "--format", "json",
        "--output", str(output_file),
        "--no-git",
        "--no-ignore",
        "--no-config",
        "--no-suppress",
        "--workers", str(workers),
    ]


def sanitize_untrusted_text(value: str, limit: int = 1000) -> str:
    """Strip control and Unicode bidi characters and truncate to ``limit``."""
    return "".join(ch for ch in value if ch.isprintable() and ch not in _BIDI_CHARS)[:limit]


def enforce_evidence_integrity(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Verify findings preserve evidence classes and never fabricate ``verified``.

    Because the hosted analyzer never invokes the external proof engine, any
    unexpected ``verified`` evidence value is rejected to uphold the trust model.
    """
    for finding in findings:
        evidence = finding.get("evidence")
        if evidence is None:
            continue
        if evidence not in ALLOWED_EVIDENCE_CLASSES:
            raise IsolationError("invalid_evidence", f"Unknown evidence class: {evidence!r}")
        if evidence == "verified":
            raise IsolationError(
                "untrusted_verified_claim",
                "Offline analyzer cannot emit 'verified' without external proof engine.",
            )
    return findings


def _apply_posix_limits(
    *,
    cpu_seconds: int,
    memory_bytes: int,
    max_output_bytes: int,
    max_open_files: int = 256,
) -> None:  # pragma: no cover - executed inside forked POSIX child process
    if _posix_resource is None:
        return
    cpu = max(1, int(cpu_seconds))
    _posix_resource.setrlimit(_posix_resource.RLIMIT_CPU, (cpu, cpu))
    _posix_resource.setrlimit(_posix_resource.RLIMIT_CORE, (0, 0))
    _posix_resource.setrlimit(_posix_resource.RLIMIT_FSIZE, (max_output_bytes, max_output_bytes))
    _posix_resource.setrlimit(_posix_resource.RLIMIT_NOFILE, (max_open_files, max_open_files))
    # RLIMIT_AS bounds total virtual address space so runaway inputs cannot OOM the host.
    mem = max(256 * 1024 * 1024, int(memory_bytes))
    _posix_resource.setrlimit(_posix_resource.RLIMIT_AS, (mem, mem))


def run_isolated_process(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout_seconds: int,
    cwd: Path | None = None,
    memory_limit_bytes: int = 2 * 1024 * 1024 * 1024,
    max_output_bytes: int = 32 * 1024 * 1024,
) -> subprocess.CompletedProcess[str]:
    """Run a command in its own process group and terminate the group on timeout."""
    kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "env": env,
    }
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    if os.name == "posix":
        kwargs["start_new_session"] = True
        if _posix_resource is not None:
            kwargs["preexec_fn"] = lambda: _apply_posix_limits(
                cpu_seconds=timeout_seconds + 5,
                memory_bytes=memory_limit_bytes,
                max_output_bytes=max_output_bytes,
            )
    proc = subprocess.Popen(argv, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            proc.kill()
        proc.communicate()
        raise IsolationError("scan_timed_out", "Analyzer process exceeded timeout.") from None
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def cleanup_job_dir(work_root: Path, job_id: str | UUID) -> None:
    """Safely remove a job directory inside ``work_root`` without following symlinks."""
    parsed = str(UUID(str(job_id)))
    target = work_root / parsed
    if target.is_symlink():
        target.unlink(missing_ok=True)
        return
    try:
        target.resolve().relative_to(work_root.resolve())
    except ValueError:
        return
    shutil.rmtree(target, ignore_errors=True)
