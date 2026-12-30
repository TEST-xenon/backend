"""Tests for JWKSCache key rotation, outage fallback, and OIDC discovery."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from jwt.algorithms import RSAAlgorithm
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "api"))

from mcp_api.jwks_cache import JWKSCache, JWKSFetchError, discover_jwks_uri
from mcp_api.oauth_metadata import SupabaseAccountBinder
from mcp_api.token_errors import InvalidTokenError


def _make_rsa_jwk(kid: str):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    return priv, jwk


def _sign(priv, kid: str, *, issuer: str, sub: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": issuer,
            "aud": "authenticated",
            "sub": sub,
            "user_id": sub,
            "role": "authenticated",
            "client_id": "client-123",
            "is_anonymous": False,
            "iat": now,
            "exp": now + 300,
        },
        priv,
        algorithm="RS256",
        headers={"kid": kid},
    )


class _DictIdentityStore:
    def __init__(self, mapping: dict[tuple[str, str], str]) -> None:
        self._m = mapping

    def get_account_id(self, *, issuer: str, subject: str) -> str | None:
        return self._m.get((issuer, subject))


def test_jwks_key_rotation_and_cooldown() -> None:
    priv1, jwk1 = _make_rsa_jwk("key-1")
    priv2, jwk2 = _make_rsa_jwk("key-2")
    issuer = "https://project-ref.supabase.co/auth/v1"
    sub = str(uuid4())

    clock = [1000.0]
    current = [{"keys": [jwk1]}]
    calls = [0]

    def fake_get(_url: str, _timeout: float, _max_bytes: int) -> dict:
        calls[0] += 1
        return current[0]

    cache = JWKSCache(
        jwks_url=f"{issuer}/.well-known/jwks.json",
        ttl_seconds=3600,
        refresh_cooldown_seconds=30,
        max_stale_seconds=86400,
        http_get=fake_get,
        clock=lambda: clock[0],
    )
    binder = SupabaseAccountBinder(
        issuer=issuer,
        jwks_cache=cache,
        identity_store=_DictIdentityStore({(issuer, sub): "acct-1"}),
    )

    # First token uses key-1 -> fetches once.
    tok1 = _sign(priv1, "key-1", issuer=issuer, sub=sub)
    acct = binder.authenticate_header(f"Bearer {tok1}")
    assert acct.account_id == "acct-1"
    assert calls[0] == 1

    # Rotate server to key-2; unknown kid within cooldown does NOT hammer endpoint.
    current[0] = {"keys": [jwk2]}
    tok2 = _sign(priv2, "key-2", issuer=issuer, sub=sub)
    clock[0] += 5
    with pytest.raises(InvalidTokenError):
        binder.authenticate_header(f"Bearer {tok2}")
    assert calls[0] == 1  # cooldown held

    # After cooldown expires, unknown kid triggers refresh and succeeds.
    clock[0] += 30
    acct2 = binder.authenticate_header(f"Bearer {tok2}")
    assert acct2.account_id == "acct-1"
    assert calls[0] == 2


def test_jwks_outage_serves_stale_then_fails_closed() -> None:
    _, jwk1 = _make_rsa_jwk("key-1")
    clock = [100.0]
    fail = [False]

    def fake_get(_url: str, _timeout: float, _max_bytes: int) -> dict:
        if fail[0]:
            raise JWKSFetchError("upstream down")
        return {"keys": [jwk1]}

    cache = JWKSCache(
        jwks_url="https://project-ref.supabase.co/auth/v1/.well-known/jwks.json",
        ttl_seconds=60,
        refresh_cooldown_seconds=10,
        max_stale_seconds=300,
        http_get=fake_get,
        clock=lambda: clock[0],
    )
    assert len(cache.get_jwks()["keys"]) == 1

    # Outage within max_stale serves cached copy.
    fail[0] = True
    clock[0] += 120
    assert len(cache.get_jwks()["keys"]) == 1
    assert cache.status_snapshot()["degraded"] is True

    # Beyond max_stale fails closed.
    clock[0] += 400
    with pytest.raises(JWKSFetchError):
        cache.get_jwks()


def test_jwks_cold_outage_fails_closed() -> None:
    def fake_get(_url: str, _timeout: float, _max_bytes: int) -> dict:
        raise JWKSFetchError("network down")

    cache = JWKSCache(
        jwks_url="https://project-ref.supabase.co/auth/v1/.well-known/jwks.json",
        http_get=fake_get,
    )
    with pytest.raises(JWKSFetchError):
        cache.get_jwks()


def test_jwks_requires_https_and_oidc_discovery() -> None:
    with pytest.raises(ValueError):
        JWKSCache(jwks_url="http://evil.example.com/.well-known/jwks.json")

    uri = discover_jwks_uri(
        "https://project-ref.supabase.co/auth/v1",
        http_get=lambda _u, _t, _m: {"jwks_uri": "https://project-ref.supabase.co/auth/v1/.well-known/jwks.json"},
    )
    assert uri == "https://project-ref.supabase.co/auth/v1/.well-known/jwks.json"
