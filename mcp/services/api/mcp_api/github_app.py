"""GitHub App minimum read-only authorization and revocation revalidation.

Pure module with no network access. Enforces:
1. Minimum read-only permissions (``contents: read``, ``metadata: read``).
2. Strict Git ref validation aligned with the Go scanner's ``gitscan`` rules.
3. Short-lived RS256 GitHub App JWT construction (max 600s TTL).
4. Single-repository scoped installation access token request payloads.
5. Dual authorization (service account AND active GitHub App installation grant)
   with explicit revalidation checkpoints before submit, start, and read.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import re
import time
from typing import Any, Protocol

import jwt

from mcp_api.github_target import GitHubTarget

# GitHub App minimum read-only permissions required for cloning and metadata.
MINIMUM_READ_ONLY_PERMISSIONS: dict[str, str] = {
    "contents": "read",
    "metadata": "read",
}

MAX_APP_JWT_TTL_SECONDS = 600
APP_JWT_CLOCK_DRIFT_SECONDS = 60
MAX_REF_LENGTH = 200
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


class GitHubAuthorizationError(Exception):
    """Raised when GitHub App dual authorization or permission checks fail."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def validate_read_only_permissions(permissions: Mapping[str, str]) -> None:
    """Require exact least-privilege read-only permissions (no write/admin)."""
    if not isinstance(permissions, Mapping):
        raise GitHubAuthorizationError("invalid_permissions", "Permissions must be a mapping.")
    for key, required in MINIMUM_READ_ONLY_PERMISSIONS.items():
        if permissions.get(key) != required:
            raise GitHubAuthorizationError(
                "insufficient_permissions",
                f"GitHub App installation is missing required '{key}: {required}' permission.",
            )
    extras = {k: v for k, v in permissions.items() if k not in MINIMUM_READ_ONLY_PERMISSIONS}
    for key, level in extras.items():
        if level != "read":
            raise GitHubAuthorizationError(
                "excessive_permissions",
                "GitHub App installation grants write or non-read permissions.",
            )
    for key in MINIMUM_READ_ONLY_PERMISSIONS:
        if permissions.get(key) != "read":
            raise GitHubAuthorizationError(
                "excessive_permissions",
                "GitHub App installation must be strictly read-only.",
            )


def parse_github_ref(ref: str) -> str:
    """Validate an optional Git branch, tag, or commit ref safely."""
    if not isinstance(ref, str) or not ref:
        raise ValueError("Git ref must be a non-empty string")
    if len(ref) > MAX_REF_LENGTH:
        raise ValueError("Git ref exceeds maximum allowed length")
    if not _REF_RE.fullmatch(ref):
        raise ValueError("Git ref contains disallowed characters")
    if ref.startswith("-") or ref.startswith("/") or ref.endswith("/"):
        raise ValueError("Git ref has an invalid prefix or suffix")
    if "//" in ref or ".." in ref or ref.endswith(".lock") or ref.endswith("."):
        raise ValueError("Git ref contains forbidden path sequences")
    return ref


def build_app_jwt(
    *,
    app_id: str | int,
    private_key_pem: str | bytes,
    ttl_seconds: int = 540,
    now: int | None = None,
) -> str:
    """Create a short-lived RS256 JWT for authenticating as a GitHub App."""
    if not str(app_id).strip():
        raise ValueError("app_id is required")
    if isinstance(ttl_seconds, bool) or not 1 <= ttl_seconds <= MAX_APP_JWT_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be between 1 and {MAX_APP_JWT_TTL_SECONDS}")
    issued_at = int(time.time()) if now is None else int(now)
    payload = {
        "iat": issued_at - APP_JWT_CLOCK_DRIFT_SECONDS,
        "exp": issued_at + ttl_seconds,
        "iss": str(app_id),
    }
    return jwt.encode(payload, private_key_pem, algorithm="RS256")


def build_installation_token_request(
    *,
    installation_id: int,
    target: GitHubTarget,
) -> tuple[str, dict[str, Any]]:
    """Build the API path and minimal single-repo read-only token request body."""
    if isinstance(installation_id, bool) or not isinstance(installation_id, int) or installation_id <= 0:
        raise ValueError("installation_id must be a positive integer")
    path = f"/app/installations/{installation_id}/access_tokens"
    body: dict[str, Any] = {
        "repositories": [target.repo],
        "permissions": dict(MINIMUM_READ_ONLY_PERMISSIONS),
    }
    return path, body


@dataclass(frozen=True, slots=True)
class InstallationGrant:
    """Current authorization state for an account's GitHub App installation."""

    account_id: str
    installation_id: int
    status: str  # "active" | "suspended" | "revoked"
    permissions: Mapping[str, str]
    repo_granted: bool
    last_verified_at: datetime | None = None
    revoked_at: datetime | None = None


class GrantStore(Protocol):
    """Persistence/revalidation source for dual GitHub App authorization."""

    def get_grant(
        self,
        *,
        account_id: str,
        installation_id: int,
        owner: str,
        repo: str,
    ) -> InstallationGrant | None:
        """Return the latest grant record for this account + installation + repo."""


class DualAuthorizationChecker:
    """Enforces dual user + GitHub App authorization at submit, start, and read."""

    def __init__(
        self,
        grant_store: GrantStore,
        *,
        max_staleness_seconds: int = 300,
    ) -> None:
        if max_staleness_seconds < 0:
            raise ValueError("max_staleness_seconds must be non-negative")
        self._store = grant_store
        self._max_staleness_seconds = max_staleness_seconds

    def _check(
        self,
        *,
        phase: str,
        account_id: str,
        installation_id: int,
        owner: str,
        repo: str,
        now: datetime | None = None,
    ) -> InstallationGrant:
        if not account_id or installation_id <= 0:
            raise GitHubAuthorizationError("not_authorized", f"GitHub authorization denied at {phase}.")
        grant = self._store.get_grant(
            account_id=account_id,
            installation_id=installation_id,
            owner=owner,
            repo=repo,
        )
        if grant is None:
            raise GitHubAuthorizationError(
                "repository_not_authorized",
                f"No active GitHub App authorization exists for this account ({phase}).",
            )
        if grant.account_id != account_id or grant.installation_id != installation_id:
            raise GitHubAuthorizationError(
                "repository_not_authorized",
                "GitHub App grant does not match the requesting account.",
            )
        if grant.status != "active" or grant.revoked_at is not None:
            raise GitHubAuthorizationError(
                "github_access_revoked",
                f"GitHub App access has been revoked ({phase}).",
            )
        if not grant.repo_granted:
            raise GitHubAuthorizationError(
                "repository_not_authorized",
                f"Repository is not authorized under this GitHub App installation ({phase}).",
            )
        validate_read_only_permissions(grant.permissions)

        current = now or datetime.now(timezone.utc)
        if grant.last_verified_at is not None:
            age = (current - grant.last_verified_at).total_seconds()
            if age > self._max_staleness_seconds:
                raise GitHubAuthorizationError(
                    "revalidation_required",
                    f"GitHub App authorization must be revalidated before {phase}.",
                )
        else:
            raise GitHubAuthorizationError(
                "revalidation_required",
                f"GitHub App authorization has not been verified ({phase}).",
            )
        return grant

    def check_at_submit(
        self,
        *,
        account_id: str,
        installation_id: int,
        target: GitHubTarget,
        now: datetime | None = None,
    ) -> InstallationGrant:
        return self._check(
            phase="submit",
            account_id=account_id,
            installation_id=installation_id,
            owner=target.owner,
            repo=target.repo,
            now=now,
        )

    def check_at_start(
        self,
        *,
        account_id: str,
        installation_id: int,
        owner: str,
        repo: str,
        now: datetime | None = None,
    ) -> InstallationGrant:
        return self._check(
            phase="start",
            account_id=account_id,
            installation_id=installation_id,
            owner=owner,
            repo=repo,
            now=now,
        )

    def check_at_read(
        self,
        *,
        account_id: str,
        installation_id: int,
        owner: str,
        repo: str,
        now: datetime | None = None,
    ) -> InstallationGrant:
        return self._check(
            phase="read",
            account_id=account_id,
            installation_id=installation_id,
            owner=owner,
            repo=repo,
            now=now,
        )
