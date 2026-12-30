"""Strict parser for canonical HTTPS GitHub repository URLs.

Pure validation foundation with no network access and only stdlib dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

MAX_TARGET_URL_LENGTH = 256

_ALLOWED_PREFIXES = (
    "https://github.com/",
    "https://www.github.com/",
)

# Printable ASCII excluding space (0x20), control chars, and non-ASCII Unicode.
_ASCII_PRINTABLE_NO_SPACE_RE = re.compile(r"^[\x21-\x7E]+$")

# Reject characters commonly used for URL confusion, encoding, or injection.
_FORBIDDEN_CHARS = frozenset("\\?#%@")

# GitHub user/organization name: 1-39 chars, alphanumeric or internal hyphen.
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")

# GitHub repository name: 1-100 chars from safe ASCII set.
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


@dataclass(frozen=True, slots=True)
class GitHubTarget:
    """Validated GitHub repository target with a freshly constructed URL."""

    owner: str
    repo: str
    canonical_url: str


def _validate_owner(owner: str) -> None:
    if not owner or owner in {".", ".."} or ".." in owner:
        raise ValueError("Invalid GitHub owner name")
    if owner.startswith("-"):
        raise ValueError("GitHub owner name must not start with '-'")
    if not _OWNER_RE.fullmatch(owner):
        raise ValueError("Invalid GitHub owner name")


def _validate_repo(repo: str) -> None:
    if not repo or repo in {".", ".."} or ".." in repo:
        raise ValueError("Invalid GitHub repository name")
    if repo.startswith("-"):
        raise ValueError("GitHub repository name must not start with '-'")
    if repo.endswith(".git"):
        raise ValueError("GitHub repository name must not end with '.git'")
    if not _REPO_RE.fullmatch(repo):
        raise ValueError("Invalid GitHub repository name")


def parse_github_target(raw: str) -> GitHubTarget:
    """Parse and strictly validate an HTTPS GitHub owner/repo URL.

    Accepts only exact ``https://github.com/<owner>/<repo>`` or
    ``https://www.github.com/<owner>/<repo>`` with an optional single trailing
    slash or ``.git`` suffix (not both). Returns a frozen :class:`GitHubTarget`
    whose ``canonical_url`` is rebuilt from validated ``owner`` and ``repo``.
    """
    if not isinstance(raw, str):
        raise ValueError("GitHub target must be a string")
    if not raw:
        raise ValueError("GitHub target must not be empty")
    if len(raw) > MAX_TARGET_URL_LENGTH:
        raise ValueError("GitHub target exceeds maximum allowed length")
    if not _ASCII_PRINTABLE_NO_SPACE_RE.fullmatch(raw):
        raise ValueError("GitHub target contains disallowed whitespace, control, or non-ASCII characters")
    if any(ch in _FORBIDDEN_CHARS for ch in raw):
        raise ValueError("GitHub target contains forbidden URL syntax")

    rest: str | None = None
    for prefix in _ALLOWED_PREFIXES:
        if raw.startswith(prefix):
            rest = raw[len(prefix):]
            break
    if rest is None:
        raise ValueError("GitHub target must start with https://github.com/ or https://www.github.com/")

    if ":" in rest:
        raise ValueError("GitHub target path must not contain ':'")

    trailing_slash = rest.endswith("/")
    if trailing_slash:
        rest = rest[:-1]

    parts = rest.split("/")
    if len(parts) != 2:
        raise ValueError("GitHub target must contain exactly owner/repo")

    owner, repo = parts
    if repo.endswith(".git"):
        if trailing_slash:
            raise ValueError("Trailing slash after '.git' suffix is not allowed")
        repo = repo[:-4]

    _validate_owner(owner)
    _validate_repo(repo)

    canonical_url = f"https://github.com/{owner}/{repo}"
    return GitHubTarget(owner=owner, repo=repo, canonical_url=canonical_url)
