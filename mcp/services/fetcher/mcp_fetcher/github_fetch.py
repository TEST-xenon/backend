"""Hardened exact-commit GitHub fetch helpers and SSRF/path/size controls.

No network request is executed by this module unless a caller explicitly invokes
git after verifying ``GITHUB_FETCH_ENABLED=true`` and dual authorization.
"""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import shutil
import stat

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")

DEFAULT_MAX_FILES = 200_000
DEFAULT_MAX_BYTES = 1024 * 1024 * 1024  # 1 GiB
DEFAULT_FETCH_TIMEOUT_SECONDS = 120


class FetchSecurityError(Exception):
    """Raised when a GitHub fetch violates URL, SSRF, ref, path, or size policy."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def is_github_fetch_enabled(env: dict[str, str] | os._Environ[str] = os.environ) -> bool:
    """Fail-closed feature gate: hosted GitHub fetching stays off unless enabled."""
    return env.get("GITHUB_FETCH_ENABLED", "false").strip().lower() == "true"


def is_allowed_public_ip(ip_text: str) -> bool:
    """Return True only for globally routable public unicast IP addresses."""
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_global and not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def build_clone_url(owner: str, repo: str) -> str:
    """Rebuild canonical HTTPS clone URL from strictly validated owner and repo."""
    if not _OWNER_RE.fullmatch(owner) or ".." in owner or owner.startswith("-"):
        raise FetchSecurityError("invalid_input", "Invalid GitHub owner.")
    if (
        not _REPO_RE.fullmatch(repo)
        or repo in {".", ".."}
        or ".." in repo
        or repo.startswith("-")
        or repo.endswith(".git")
    ):
        raise FetchSecurityError("invalid_input", "Invalid GitHub repository name.")
    return f"https://github.com/{owner}/{repo}.git"


def validate_commit_sha(commit_sha: str) -> str:
    if not _COMMIT_RE.fullmatch(commit_sha):
        raise FetchSecurityError("invalid_commit", "Commit SHA must be 40 lowercase hex characters.")
    return commit_sha


def validate_ref(ref: str) -> str:
    if (
        not _REF_RE.fullmatch(ref)
        or ref.startswith("-")
        or ref.startswith("/")
        or ref.endswith("/")
        or "//" in ref
        or ".." in ref
        or ref.endswith(".lock")
        or ref.endswith(".")
    ):
        raise FetchSecurityError("invalid_ref", "Git ref is invalid.")
    return ref


def hardened_git_base_flags() -> list[str]:
    """Git config flags that neutralize hooks, redirects, symlinks, and protocols."""
    return [
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "http.followRedirects=false",
        "-c", "http.sslVerify=true",
        "-c", "core.symlinks=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
        "-c", "credential.helper=",
        "-c", "fetch.fsckObjects=true",
        "-c", "transfer.fsckObjects=true",
        "-c", "submodule.recurse=false",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
    ]


def hardened_git_env(tmp_dir: Path | None = None) -> dict[str, str]:
    """Minimal environment preventing ambient credentials, global config, or prompts."""
    env = {
        "PATH": "/usr/bin:/bin",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ASKPASS": "/bin/false",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }
    if tmp_dir is not None:
        env["TMPDIR"] = str(tmp_dir)
        env["HOME"] = str(tmp_dir)
    return env


def build_fetch_commit_argv(
    *,
    owner: str,
    repo: str,
    commit_sha: str,
    dest_dir: Path,
) -> list[str]:
    """Build exact-commit shallow fetch argv (never uses shell, never embeds tokens)."""
    url = build_clone_url(owner, repo)
    sha = validate_commit_sha(commit_sha)
    return [
        "git",
        "-C", str(dest_dir),
        *hardened_git_base_flags(),
        "fetch",
        "--depth", "1",
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        url,
        sha,
    ]


def build_ls_remote_argv(*, owner: str, repo: str, ref: str = "HEAD") -> list[str]:
    """Build ref-resolution argv using canonical URL and hardened flags."""
    url = build_clone_url(owner, repo)
    target_ref = "HEAD" if ref == "HEAD" else validate_ref(ref)
    return [
        "git",
        *hardened_git_base_flags(),
        "ls-remote",
        "--",
        url,
        target_ref,
    ]


def redact_token(text: str, token: str | None) -> str:
    """Remove any occurrence of an installation token from error/log text."""
    if not token or not text:
        return text
    return text.replace(token, "[REDACTED]")


def sanitize_and_verify_checkout(
    checkout_root: Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[int, int]:
    """Delete ``.git`` metadata and enforce symlink, path-escape, file, and byte caps.

    Returns ``(regular_file_count, total_bytes)``.
    """
    if checkout_root.is_symlink() or not checkout_root.is_dir():
        raise FetchSecurityError("invalid_checkout", "Checkout root must be a real directory.")
    root_resolved = checkout_root.resolve()

    # Remove .git before handing the tree to the analyzer.
    git_dir = checkout_root / ".git"
    if git_dir.is_symlink():
        git_dir.unlink()
    elif git_dir.is_dir():
        shutil.rmtree(git_dir)
    elif git_dir.exists():
        git_dir.unlink()

    files_seen = 0
    bytes_seen = 0

    for current, dirnames, filenames in os.walk(checkout_root, followlinks=False):
        current_path = Path(current)
        # Never follow or retain symlinked directories.
        for dname in list(dirnames):
            candidate = current_path / dname
            if candidate.is_symlink():
                candidate.unlink()
                dirnames.remove(dname)
                continue
            try:
                candidate.resolve().relative_to(root_resolved)
            except ValueError:
                raise FetchSecurityError("path_escape", "Directory escaped checkout root.") from None

        for fname in filenames:
            candidate = current_path / fname
            lstat = candidate.lstat()
            if stat.S_ISLNK(lstat.st_mode):
                candidate.unlink()
                continue
            if not stat.S_ISREG(lstat.st_mode):
                raise FetchSecurityError("unsupported_file_type", "Checkout contains non-regular file.")
            try:
                candidate.resolve().relative_to(root_resolved)
            except ValueError:
                raise FetchSecurityError("path_escape", "File escaped checkout root.") from None

            files_seen += 1
            if files_seen > max_files:
                raise FetchSecurityError("repository_too_large", "Repository exceeds maximum file count.")
            bytes_seen += lstat.st_size
            if bytes_seen > max_bytes:
                raise FetchSecurityError("repository_too_large", "Repository exceeds maximum byte size.")

    return files_seen, bytes_seen
