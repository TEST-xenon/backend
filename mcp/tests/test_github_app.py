"""Tests for GitHub App least-privilege permissions and dual authorization."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

API_DIR = Path(__file__).resolve().parents[1] / "services" / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from mcp_api.github_app import (  # noqa: E402
    DualAuthorizationChecker,
    GitHubAuthorizationError,
    InstallationGrant,
    MINIMUM_READ_ONLY_PERMISSIONS,
    build_app_jwt,
    build_installation_token_request,
    parse_github_ref,
    validate_read_only_permissions,
)
from mcp_api.github_target import parse_github_target  # noqa: E402


class FakeGrantStore:
    def __init__(self) -> None:
        self.grants: dict[tuple[str, int, str, str], InstallationGrant] = {}

    def put(self, owner: str, repo: str, grant: InstallationGrant) -> None:
        self.grants[(grant.account_id, grant.installation_id, owner, repo)] = grant

    def get_grant(self, *, account_id: str, installation_id: int, owner: str, repo: str):
        return self.grants.get((account_id, installation_id, owner, repo))


def test_minimum_read_only_permissions_enforced() -> None:
    validate_read_only_permissions(MINIMUM_READ_ONLY_PERMISSIONS)
    with pytest.raises(GitHubAuthorizationError) as exc:
        validate_read_only_permissions({"contents": "write", "metadata": "read"})
    assert exc.value.code == "insufficient_permissions"
    with pytest.raises(GitHubAuthorizationError) as exc:
        validate_read_only_permissions({"contents": "read", "metadata": "read", "pull_requests": "write"})
    assert exc.value.code == "excessive_permissions"
    with pytest.raises(GitHubAuthorizationError):
        validate_read_only_permissions({"metadata": "read"})


def test_parse_github_ref() -> None:
    assert parse_github_ref("main") == "main"
    assert parse_github_ref("release/v1.2.3") == "release/v1.2.3"
    for bad in ("", "-main", "/main", "main/", "a//b", "a..b", "foo.lock", "foo.", "bad ref", "a?b"):
        with pytest.raises(ValueError):
            parse_github_ref(bad)


def test_build_app_jwt_and_scoped_installation_request() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = build_app_jwt(app_id=12345, private_key_pem=priv, ttl_seconds=300, now=1_700_000_000)
    claims = jwt.decode(token, priv.public_key(), algorithms=["RS256"], options={"verify_exp": False})
    assert claims["iss"] == "12345"
    assert claims["iat"] == 1_699_999_940
    assert claims["exp"] == 1_700_000_300
    with pytest.raises(ValueError):
        build_app_jwt(app_id=12345, private_key_pem=priv, ttl_seconds=601)

    target = parse_github_target("https://github.com/octocat/hello-world")
    path, body = build_installation_token_request(installation_id=42, target=target)
    assert path == "/app/installations/42/access_tokens"
    assert body == {
        "repositories": ["hello-world"],
        "permissions": {"contents": "read", "metadata": "read"},
    }


def test_dual_auth_revalidates_at_submit_start_and_read() -> None:
    now = datetime.now(timezone.utc)
    store = FakeGrantStore()
    checker = DualAuthorizationChecker(store, max_staleness_seconds=300)
    target = parse_github_target("https://github.com/acme/secret-repo")

    grant = InstallationGrant(
        account_id="acct-1",
        installation_id=99,
        status="active",
        permissions={"contents": "read", "metadata": "read"},
        repo_granted=True,
        last_verified_at=now,
    )
    store.put("acme", "secret-repo", grant)

    checker.check_at_submit(account_id="acct-1", installation_id=99, target=target, now=now)
    checker.check_at_start(account_id="acct-1", installation_id=99, owner="acme", repo="secret-repo", now=now)
    checker.check_at_read(account_id="acct-1", installation_id=99, owner="acme", repo="secret-repo", now=now)

    # Another account cannot reuse installation 99.
    with pytest.raises(GitHubAuthorizationError) as exc:
        checker.check_at_read(account_id="acct-2", installation_id=99, owner="acme", repo="secret-repo", now=now)
    assert exc.value.code == "repository_not_authorized"

    # Stale verification must be rejected.
    with pytest.raises(GitHubAuthorizationError) as exc:
        checker.check_at_start(
            account_id="acct-1",
            installation_id=99,
            owner="acme",
            repo="secret-repo",
            now=now + timedelta(seconds=301),
        )
    assert exc.value.code == "revalidation_required"

    # Revoking access immediately blocks subsequent read checks.
    revoked = InstallationGrant(
        account_id="acct-1",
        installation_id=99,
        status="revoked",
        permissions={"contents": "read", "metadata": "read"},
        repo_granted=True,
        last_verified_at=now,
        revoked_at=now,
    )
    store.put("acme", "secret-repo", revoked)
    with pytest.raises(GitHubAuthorizationError) as exc:
        checker.check_at_read(account_id="acct-1", installation_id=99, owner="acme", repo="secret-repo", now=now)
    assert exc.value.code == "github_access_revoked"
