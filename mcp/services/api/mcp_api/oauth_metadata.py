"""RFC 9728 OAuth 2.0 Protected Resource Metadata and Supabase account binding.

No network access is performed. Raw bearer tokens are never persisted, logged,
or included in exception messages or returned identity records.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlparse

from mcp_api.jwks_cache import JWKSCache
from mcp_api.supabase_tokens import verify_supabase_oauth_token
from mcp_api.token_errors import InvalidTokenError, MAX_TOKEN_LENGTH

DEFAULT_SCOPES = (
    "openid",
    "email",
    "profile",
)


@dataclass(frozen=True, slots=True)
class ProtectedResourceConfig:
    """Configuration for RFC 9728 metadata discovery and WWW-Authenticate."""

    resource: str
    authorization_servers: tuple[str, ...]
    scopes_supported: tuple[str, ...] = DEFAULT_SCOPES
    bearer_methods_supported: tuple[str, ...] = ("header",)
    metadata_url: str | None = None

    def __post_init__(self) -> None:
        _require_https_url(self.resource, "resource")
        if not self.authorization_servers:
            raise ValueError("authorization_servers must contain at least one HTTPS issuer URL")
        for issuer in self.authorization_servers:
            _require_https_url(issuer, "authorization_server")
        if not self.bearer_methods_supported:
            raise ValueError("bearer_methods_supported must not be empty")
        if self.metadata_url is not None:
            _require_https_url(self.metadata_url, "metadata_url")


def _require_https_url(value: str, label: str) -> None:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError(f"{label} must be a non-empty URL string")
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"{label} must use https:// with a valid hostname")
    if parsed.query or parsed.fragment:
        raise ValueError(f"{label} must not contain query or fragment components")


def derive_metadata_url(resource: str) -> str:
    """Derive the RFC 9728 well-known URL from an MCP resource identifier."""
    _require_https_url(resource, "resource")
    parsed = urlparse(resource)
    base = f"https://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    return f"{base}/.well-known/oauth-protected-resource{path}"


def build_protected_resource_metadata(config: ProtectedResourceConfig) -> dict[str, Any]:
    """Return an RFC 9728 Protected Resource Metadata JSON dictionary."""
    return {
        "resource": config.resource,
        "authorization_servers": list(config.authorization_servers),
        "scopes_supported": list(config.scopes_supported),
        "bearer_methods_supported": list(config.bearer_methods_supported),
    }


def _quote_header_param(value: str) -> str:
    if any(ch in value for ch in ('"', "\\", "\r", "\n")):
        raise ValueError("Header parameter contains disallowed characters")
    return f'"{value}"'


def build_bearer_challenge(
    *,
    resource_metadata_url: str,
    error: str | None = None,
    scope: str | None = None,
    error_description: str | None = None,
) -> str:
    """Build an RFC 6750 / RFC 9728 compliant WWW-Authenticate Bearer header."""
    _require_https_url(resource_metadata_url, "resource_metadata_url")
    parts = [f"resource_metadata={_quote_header_param(resource_metadata_url)}"]
    if error is not None:
        if error not in {"invalid_request", "invalid_token", "insufficient_scope"}:
            raise ValueError("Unsupported OAuth bearer error code")
        parts.append(f"error={_quote_header_param(error)}")
    if scope is not None:
        if not scope.strip():
            raise ValueError("scope must be non-empty when provided")
        parts.append(f"scope={_quote_header_param(scope)}")
    if error_description is not None:
        parts.append(f"error_description={_quote_header_param(error_description)}")
    return "Bearer " + ", ".join(parts)


class IdentityStore(Protocol):
    """Persistence contract mapping verified OAuth (issuer, sub) to account_id."""

    def get_account_id(self, *, issuer: str, subject: str) -> str | None:
        """Return active internal account_id for (issuer, subject), or None."""


@dataclass(frozen=True, slots=True)
class AuthenticatedAccount:
    """Minimal authenticated principal passed into tool handlers.

    Contains only the internal account UUID string, provider name, and granted
    scopes. Never holds the bearer token.
    """

    account_id: str
    auth_method: str
    scopes: frozenset[str]
    client_id: str | None = None


class AccountNotBoundError(Exception):
    """Raised when a verified OAuth identity has no active bound account."""


class SupabaseAccountBinder:
    """Bind verified Supabase OAuth users to active Encryp accounts.

Only tokens with a Supabase OAuth client_id are accepted. Scan entitlement and
repository access remain separate server-side authorization decisions.
    """

    def __init__(
        self,
        *,
        issuer: str,
        jwks_cache: JWKSCache,
        identity_store: IdentityStore,
        audience: str | Sequence[str] = "authenticated",
    ) -> None:
        _require_https_url(issuer, "issuer")
        if not issuer.endswith("/auth/v1"):
            raise ValueError("Supabase issuer must end with /auth/v1")
        self._issuer = issuer
        if isinstance(audience, str):
            audiences = tuple(part.strip() for part in audience.split(",") if part.strip())
        else:
            audiences = tuple(str(part).strip() for part in audience if isinstance(part, str) and part.strip())
        if not audiences:
            raise ValueError("audience must not be empty")
        self._audience: str | tuple[str, ...] = audiences[0] if len(audiences) == 1 else audiences
        self._jwks_cache = jwks_cache
        self._store = identity_store

    def authenticate_header(self, authorization_header: str) -> AuthenticatedAccount:
        if not isinstance(authorization_header, str) or not authorization_header.startswith("Bearer "):
            raise InvalidTokenError("Missing Bearer authorization header")
        token = authorization_header[7:]
        if len(token) > MAX_TOKEN_LENGTH:
            raise InvalidTokenError("Token format is invalid")
        try:
            import jwt as _jwt
            header = _jwt.get_unverified_header(token)
            kid = header.get("kid") if isinstance(header, Mapping) else None
            jwks = self._jwks_cache.get_jwks_for_kid(kid) if isinstance(kid, str) and kid else self._jwks_cache.get_jwks()
        except Exception:
            raise InvalidTokenError("Unable to verify token signing key") from None
        identity = verify_supabase_oauth_token(token, jwks=jwks, issuer=self._issuer, audience=self._audience)
        account_id = self._store.get_account_id(issuer=self._issuer, subject=identity.sub)
        if not account_id:
            raise AccountNotBoundError("Authenticated identity is not bound to an active account")
        return AuthenticatedAccount(account_id=account_id, auth_method="supabase", scopes=frozenset(), client_id=identity.client_id)


def resolve_auth_mode(env: Mapping[str, str]) -> str:
    """Determine active auth mode from environment without enabling unsafe defaults."""
    raw = env.get("MCP_AUTH_MODE", "invite_key").strip().lower()
    if raw not in {"invite_key", "supabase"}:
        raise ValueError("MCP_AUTH_MODE must be one of: invite_key, supabase")
    if raw == "supabase":
        if not env.get("SUPABASE_PROJECT_URL") or not env.get("MCP_RESOURCE_URL"):
            raise ValueError("SUPABASE_PROJECT_URL and MCP_RESOURCE_URL are required when Supabase auth is enabled")
    return raw


def has_all_scopes(account: AuthenticatedAccount, required: Sequence[str]) -> bool:
    return all(scope in account.scopes for scope in required)
