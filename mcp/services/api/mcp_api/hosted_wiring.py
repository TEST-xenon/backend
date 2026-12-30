"""Hosted MCP wiring helpers: Postgres identity/grant stores and auth config.

Keeps live DB adapters, scope maps, and untrusted-text sanitization in one small
module without introducing external network dependencies at import time.
"""
from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from mcp_api.github_app import InstallationGrant
from mcp_api.oauth_metadata import (
    AuthenticatedAccount,
    ProtectedResourceConfig,
    derive_metadata_url,
    resolve_auth_mode,
)

# Unicode bidi overrides/isolates and directional marks that can spoof paths or text.
_BIDI_CHARS = frozenset(
    "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)

# Required OAuth scope per MCP tool when authenticated via Auth0.
# Supabase OAuth currently has no application-defined scopes; account ownership,
# GitHub grants, and desktop-client identity are checked in the handlers.
TOOL_SCOPES: dict[str, str] = {
    "lookup_algorithm": "mcp:read",
    "data_status": "mcp:read",
    "get_scan": "mcp:read",
    "list_findings": "mcp:read",
    "coverage_report": "mcp:read",
    "list_scans": "mcp:read",
    "start_scan": "mcp:scan",
    "pair_desktop": "mcp:scan",
    "start_local_scan": "mcp:scan",
    "cancel_scan": "mcp:scan",
    "delete_scan": "mcp:scan",
    "gap_finder": "mcp:read",
    "check_snippet": "mcp:scan",
    "send_feedback": "mcp:read",
}

principal_context: ContextVar[AuthenticatedAccount | None] = ContextVar("principal", default=None)


class HostedConfigError(ValueError):
    """Raised when hosted auth or feature configuration is incomplete or unsafe."""


def sanitize_untrusted_text(value: str, limit: int = 200) -> str:
    """Keep repository-derived text inert by stripping control and bidi characters."""
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value if ch.isprintable() and ch not in _BIDI_CHARS)[:limit]


def build_resource_config_from_env(env: Mapping[str, str]) -> ProtectedResourceConfig | None:
    """Build RFC 9728 metadata for the configured hosted OAuth provider."""
    mode = resolve_auth_mode(env)
    if mode == "invite_key":
        return None
    resource = env.get("MCP_RESOURCE_URL", "").strip()
    project_url = env.get("SUPABASE_PROJECT_URL", "").strip().rstrip("/")
    issuer = f"{project_url}/auth/v1" if project_url else ""
    scopes = ("openid", "email", "profile")
    if not resource or not issuer:
        raise HostedConfigError("MCP_RESOURCE_URL and SUPABASE_PROJECT_URL are required when Supabase auth is enabled.")
    metadata_url = env.get("MCP_RESOURCE_METADATA_URL", "").strip() or derive_metadata_url(resource)
    return ProtectedResourceConfig(
        resource=resource,
        authorization_servers=(issuer,),
        scopes_supported=scopes,
        metadata_url=metadata_url,
    )


def looks_like_jwt(token: str) -> bool:
    """Return True if a bearer token has compact JWS structure (3 non-empty segments)."""
    parts = token.split(".")
    return len(parts) == 3 and all(parts)


def is_github_fetch_enabled(env: Mapping[str, str]) -> bool:
    """Fail-closed gate for hosted GitHub scanning on the API side."""
    return env.get("GITHUB_FETCH_ENABLED", "false").strip().lower() == "true"


def is_gap_finder_enabled(env: Mapping[str, str]) -> bool:
    """Fail-closed gate for the private deterministic gap finder.

    Stays false until proprietary rules are mounted privately outside the public repo.
    """
    return env.get("GAP_FINDER_ENABLED", "false").strip().lower() == "true"


@dataclass(frozen=True, slots=True)
class PostgresIdentityStore:
    """Resolves OAuth identities; optionally provisions verified Supabase users."""

    db_factory: Any
    auto_provision: bool = False

    def get_account_id(self, *, issuer: str, subject: str) -> str | None:
        with self.db_factory() as conn:
            row = conn.execute(
                """SELECT i.account_id
                     FROM mcp.identities i
                     JOIN mcp.accounts a ON a.id = i.account_id
                    WHERE i.issuer = %s
                      AND i.subject = %s
                      AND a.status = 'active'""",
                (issuer, subject),
            ).fetchone()
            if row is not None:
                return str(row["account_id"])
            if not self.auto_provision:
                return None

            # Called only after Supabase JWT signature, issuer, audience, role,
            # subject and OAuth client_id verification. The unique identity pair
            # makes concurrent first logins converge on one account.
            new_account = conn.execute(
                "INSERT INTO mcp.accounts (label) VALUES ('Supabase user') RETURNING id"
            ).fetchone()
            account_id = new_account["id"]
            inserted = conn.execute(
                """INSERT INTO mcp.identities (account_id,provider,issuer,subject)
                   VALUES (%s,'oauth',%s,%s)
                   ON CONFLICT (issuer,subject) DO NOTHING RETURNING account_id""",
                (account_id, issuer, subject),
            ).fetchone()
            if inserted is not None:
                return str(inserted["account_id"])

            # Another login inserted this identity, or it already belongs to a
            # suspended account. Do not leave an unused account behind.
            conn.execute("DELETE FROM mcp.accounts WHERE id=%s", (account_id,))
            existing = conn.execute(
                """SELECT i.account_id
                     FROM mcp.identities i
                     JOIN mcp.accounts a ON a.id = i.account_id
                    WHERE i.issuer = %s AND i.subject = %s AND a.status = 'active'""",
                (issuer, subject),
            ).fetchone()
            return str(existing["account_id"]) if existing else None


@dataclass(frozen=True, slots=True)
class PostgresGrantStore:
    """Reads latest GitHub App installation and repo grant state for dual auth."""

    db_factory: Any

    def get_grant(
        self,
        *,
        account_id: str,
        installation_id: int,
        owner: str,
        repo: str,
    ) -> InstallationGrant | None:
        try:
            acct_uuid = UUID(account_id)
        except ValueError:
            return None
        with self.db_factory() as conn:
            inst = conn.execute(
                """SELECT account_id, installation_id, permissions, status,
                          last_verified_at, revoked_at
                     FROM mcp.github_installations
                    WHERE account_id = %s
                      AND installation_id = %s""",
                (acct_uuid, installation_id),
            ).fetchone()
            if inst is None:
                return None
            repo_row = conn.execute(
                """SELECT last_verified_at, revoked_at
                     FROM mcp.github_repo_grants
                    WHERE account_id = %s
                      AND installation_id = %s
                      AND lower(owner) = lower(%s)
                      AND lower(repo) = lower(%s)""",
                (acct_uuid, installation_id, owner, repo),
            ).fetchone()
            repo_granted = repo_row is not None and repo_row["revoked_at"] is None
            last_verified = inst["last_verified_at"]
            if repo_row is not None and repo_row["last_verified_at"] is not None:
                if last_verified is None or repo_row["last_verified_at"] < last_verified:
                    last_verified = repo_row["last_verified_at"]
            revoked_at = inst["revoked_at"]
            if repo_row is not None and repo_row["revoked_at"] is not None and revoked_at is None:
                revoked_at = repo_row["revoked_at"]
            permissions = inst["permissions"] if isinstance(inst["permissions"], Mapping) else {}
            return InstallationGrant(
                account_id=str(inst["account_id"]),
                installation_id=int(inst["installation_id"]),
                status=str(inst["status"]),
                permissions=permissions,
                repo_granted=repo_granted,
                last_verified_at=last_verified,
                revoked_at=revoked_at,
            )
