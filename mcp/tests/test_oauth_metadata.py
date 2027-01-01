"""Tests for RFC 9728 Protected Resource Metadata and Supabase account binding."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from jwt.algorithms import RSAAlgorithm
import pytest

API_DIR = Path(__file__).resolve().parents[1] / "services" / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from mcp_api.jwks_cache import JWKSCache  # noqa: E402
from mcp_api.oauth_metadata import (  # noqa: E402
    AccountNotBoundError,
    ProtectedResourceConfig,
    SupabaseAccountBinder,
    build_bearer_challenge,
    build_protected_resource_metadata,
    derive_metadata_url,
    resolve_auth_mode,
)
from mcp_api.token_errors import InvalidTokenError  # noqa: E402

PROJECT_URL = "https://project-ref.supabase.co"
ISSUER = f"{PROJECT_URL}/auth/v1"
AUDIENCE = "https://mcp.encrypp.example/mcp"
SUBJECT = str(uuid4())


class FakeIdentityStore:
    def __init__(self, mapping: dict[tuple[str, str], str]) -> None:
        self._mapping = mapping

    def get_account_id(self, *, issuer: str, subject: str) -> str | None:
        return self._mapping.get((issuer, subject))


def _make_key_and_jwks(kid: str = "k1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    return priv, {"keys": [jwk]}


def _mint(priv, *, sub: str = SUBJECT, kid: str = "k1", iss: str = ISSUER, aud: str = "authenticated"):
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "iss": iss,
            "aud": aud,
            "sub": sub,
            "user_id": sub,
            "role": "authenticated",
            "client_id": "client-123",
            "is_anonymous": False,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        priv,
        algorithm="RS256",
        headers={"kid": kid},
    )


def test_rfc9728_metadata_and_bearer_challenge() -> None:
    cfg = ProtectedResourceConfig(
        resource=AUDIENCE,
        authorization_servers=(ISSUER,),
        scopes_supported=("openid", "email", "profile"),
    )
    meta = build_protected_resource_metadata(cfg)
    assert meta == {
        "resource": AUDIENCE,
        "authorization_servers": [ISSUER],
        "scopes_supported": ["openid", "email", "profile"],
        "bearer_methods_supported": ["header"],
    }
    url = derive_metadata_url(AUDIENCE)
    assert url == "https://mcp.encrypp.example/.well-known/oauth-protected-resource/mcp"
    header = build_bearer_challenge(
        resource_metadata_url=url,
        error="invalid_token",
    )
    assert f'resource_metadata="{url}"' in header
    assert 'error="invalid_token"' in header


def test_rejects_http_resource_and_header_injection() -> None:
    with pytest.raises(ValueError):
        ProtectedResourceConfig(resource="http://mcp.example/mcp", authorization_servers=(ISSUER,))
    with pytest.raises(ValueError):
        build_bearer_challenge(
            resource_metadata_url="https://mcp.example/.well-known/oauth-protected-resource",
            scope='openid\r\nX-Evil: 1',
        )


def test_supabase_account_binder_binds_and_hides_token() -> None:
    priv, jwks = _make_key_and_jwks()
    binder = SupabaseAccountBinder(
        issuer=ISSUER,
        jwks_cache=JWKSCache(static_jwks=jwks),
        identity_store=FakeIdentityStore({(ISSUER, SUBJECT): "acct-uuid-1"}),
    )
    token = _mint(priv)
    principal = binder.authenticate_header(f"Bearer {token}")
    assert principal.account_id == "acct-uuid-1"
    assert principal.auth_method == "supabase"
    assert principal.client_id == "client-123"
    assert token not in repr(principal)


def test_supabase_account_binder_rejects_unbound_and_bad_header() -> None:
    priv, jwks = _make_key_and_jwks()
    binder = SupabaseAccountBinder(
        issuer=ISSUER,
        jwks_cache=JWKSCache(static_jwks=jwks),
        identity_store=FakeIdentityStore({(ISSUER, SUBJECT): "acct-uuid-1"}),
    )
    with pytest.raises(InvalidTokenError):
        binder.authenticate_header("Basic abc")
    with pytest.raises(AccountNotBoundError):
        binder.authenticate_header(f"Bearer {_mint(priv, sub=str(uuid4()))}")


def test_resolve_auth_mode_fails_closed() -> None:
    assert resolve_auth_mode({}) == "invite_key"
    with pytest.raises(ValueError):
        resolve_auth_mode({"MCP_AUTH_MODE": "supabase"})
    assert (
        resolve_auth_mode(
            {"MCP_AUTH_MODE": "supabase", "SUPABASE_PROJECT_URL": PROJECT_URL, "MCP_RESOURCE_URL": AUDIENCE}
        )
        == "supabase"
    )
    for bad in ("auth0", "dual", "none"):
        with pytest.raises(ValueError):
            resolve_auth_mode({"MCP_AUTH_MODE": bad})


def test_oauth_metadata_does_not_advertise_imaginary_tool_scopes() -> None:
    from mcp_api.oauth_metadata import DEFAULT_SCOPES

    assert DEFAULT_SCOPES == ("openid", "email", "profile")
    cfg = ProtectedResourceConfig(resource=AUDIENCE, authorization_servers=(ISSUER,))
    assert cfg.scopes_supported == ("openid", "email", "profile")

