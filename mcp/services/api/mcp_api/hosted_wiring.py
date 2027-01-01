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

# Supabase OAuth issues only standard OIDC identity scopes. Encrypp enforces
# server-side tool policy (browser vs. desktop allowlist, active account status,
# and GitHub repository grants) rather than imaginary custom OAuth tool scopes.
SUPABASE_IDENTITY_SCOPES: tuple[str, ...] = ("openid", "email", "profile")
DESKTOP_ONLY_TOOLS: frozenset[str] = frozenset({"start_local_scan"})
READ_ONLY_TOOLS: frozenset[str] = frozenset({
    "lookup_algorithm",
    "data_status",
    "get_scan",
    "list_findings",
    "coverage_report",
    "list_scans",
    "list_devices",
    "gap_finder",
    "send_feedback",
})
SCAN_OR_RESEARCH_TOOLS: frozenset[str] = frozenset({
    "start_scan",
    "start_device_repo_scan",
    "pair_scanner",
    "pair_desktop",
    "start_local_scan",
    "revoke_device",
    "cancel_scan",
    "delete_scan",
    "check_snippet",
    "submit_scan_example",
    "submit_detection_feedback",
    "submit_conversation_example",
})

principal_context: ContextVar[AuthenticatedAccount | None] = ContextVar("principal", default=None)


class HostedConfigError(ValueError):
    """Raised when hosted auth or feature configuration is incomplete or unsafe."""


def sanitize_untrusted_text(value: str, limit: int = 200) -> str:
    """Keep repository-derived text inert by stripping control and bidi characters."""
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value if ch.isprintable() and ch not in _BIDI_CHARS)[:limit]


def parse_allowed_hosts(env: Mapping[str, str]) -> tuple[str, ...]:
    """Return primary MCP_ALLOWED_HOST plus optional comma-separated MCP_COMPAT_HOSTS."""
    primary = env.get("MCP_ALLOWED_HOST", "127.0.0.1:8090").strip()
    compat = env.get("MCP_COMPAT_HOSTS", "").strip()
    hosts: list[str] = []
    for raw in [primary, *compat.split(",")]:
        host = raw.strip()
        if host and host not in hosts:
            hosts.append(host)
    return tuple(hosts) or ("127.0.0.1:8090",)


def parse_supabase_audiences(env: Mapping[str, str]) -> tuple[str, ...]:
    """Return primary SUPABASE_AUDIENCE plus optional SUPABASE_TRANSITION_AUDIENCES."""
    primary = env.get("SUPABASE_AUDIENCE", "authenticated").strip() or "authenticated"
    extra = env.get("SUPABASE_TRANSITION_AUDIENCES", "").strip()
    audiences: list[str] = [primary]
    for raw in extra.split(","):
        aud = raw.strip()
        if aud and aud not in audiences:
            audiences.append(aud)
    return tuple(audiences)


def build_resource_config_from_env(env: Mapping[str, str]) -> ProtectedResourceConfig | None:
    """Build RFC 9728 metadata for the configured hosted OAuth provider."""
    mode = resolve_auth_mode(env)
    if mode == "invite_key":
        return None
    resource = env.get("MCP_RESOURCE_URL", "").strip()
    project_url = env.get("SUPABASE_PROJECT_URL", "").strip().rstrip("/")
    issuer = f"{project_url}/auth/v1" if project_url else ""
    if not resource or not issuer:
        raise HostedConfigError("MCP_RESOURCE_URL and SUPABASE_PROJECT_URL are required when Supabase auth is enabled.")
    metadata_url = env.get("MCP_RESOURCE_METADATA_URL", "").strip() or derive_metadata_url(resource)
    return ProtectedResourceConfig(
        resource=resource,
        authorization_servers=(issuer,),
        scopes_supported=SUPABASE_IDENTITY_SCOPES,
        metadata_url=metadata_url,
    )


def build_compat_resource_config_from_env(env: Mapping[str, str]) -> ProtectedResourceConfig | None:
    """Build optional RFC 9728 metadata for temporary compat endpoint (e.g. encrypp.com/api/mcp)."""
    mode = resolve_auth_mode(env)
    if mode == "invite_key":
        return None
    compat_resource = env.get("MCP_COMPAT_RESOURCE_URL", "").strip()
    if not compat_resource:
        return None
    project_url = env.get("SUPABASE_PROJECT_URL", "").strip().rstrip("/")
    issuer = f"{project_url}/auth/v1" if project_url else ""
    if not issuer:
        raise HostedConfigError("SUPABASE_PROJECT_URL is required when Supabase auth is enabled.")
    metadata_url = derive_metadata_url(compat_resource)
    return ProtectedResourceConfig(
        resource=compat_resource,
        authorization_servers=(issuer,),
        scopes_supported=SUPABASE_IDENTITY_SCOPES,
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
