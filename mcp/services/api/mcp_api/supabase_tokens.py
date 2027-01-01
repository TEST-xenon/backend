"""Verify user-delegated Supabase OAuth access tokens for the hosted MCP.

Supabase OAuth does not currently issue application-defined scopes. Authorization
to scan is enforced by Encryp's account entitlements after token verification.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import re
from typing import Any
from uuid import UUID

import jwt
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from jwt.exceptions import InvalidTokenError as JWTInvalidTokenError

from mcp_api.token_errors import InvalidTokenError, MAX_TOKEN_LENGTH

_TOKEN_RE = re.compile(r"^[\x21-\x7E]+$")
_ALGORITHMS = {"RS256": ("RSA", RSAAlgorithm, RSAPublicKey), "ES256": ("EC", ECAlgorithm, EllipticCurvePublicKey)}


@dataclass(frozen=True, slots=True)
class SupabaseTokenIdentity:
    sub: str
    client_id: str


def _normalize_audiences(audience: str | Sequence[str]) -> tuple[str, ...]:
    if isinstance(audience, str):
        items = [part.strip() for part in audience.split(",") if part.strip()]
    else:
        items = [str(part).strip() for part in audience if isinstance(part, str) and part.strip()]
    deduped: list[str] = []
    for item in items:
        if item not in deduped:
            deduped.append(item)
    return tuple(deduped)


def verify_supabase_oauth_token(
    token: str, *, jwks: Mapping[str, Any], issuer: str, audience: str | Sequence[str] = "authenticated"
) -> SupabaseTokenIdentity:
    """Accept only signed Supabase user OAuth tokens from the configured project."""
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH or not _TOKEN_RE.fullmatch(token):
        raise InvalidTokenError("Token format is invalid")
    if len(token.split(".")) != 3 or not all(token.split(".")):
        raise InvalidTokenError("Token format is invalid")
    expected_audiences = _normalize_audiences(audience)
    if not issuer or not expected_audiences or not isinstance(jwks, Mapping) or not isinstance(jwks.get("keys"), list):
        raise ValueError("Supabase verifier configuration is incomplete")
    try:
        header = jwt.get_unverified_header(token)
    except JWTInvalidTokenError:
        raise InvalidTokenError("Token header is invalid") from None
    alg = header.get("alg") if isinstance(header, Mapping) else None
    kid = header.get("kid") if isinstance(header, Mapping) else None
    if alg not in _ALGORITHMS or not isinstance(kid, str) or not kid:
        raise InvalidTokenError("Token signing key is invalid")
    kty, loader, key_type = _ALGORITHMS[alg]
    matches = [k for k in jwks["keys"] if isinstance(k, Mapping) and k.get("kid") == kid]
    if len(matches) != 1:
        raise InvalidTokenError("Token signing key is invalid")
    jwk = matches[0]
    if jwk.get("kty") != kty or jwk.get("alg", alg) != alg or jwk.get("use", "sig") != "sig":
        raise InvalidTokenError("Token signing key is invalid")
    if alg == "ES256" and jwk.get("crv") != "P-256":
        raise InvalidTokenError("Token signing key is invalid")
    try:
        key = loader.from_jwk(json.dumps(dict(jwk)))
        if not isinstance(key, key_type):
            raise ValueError("wrong key type")
        claims = jwt.decode(
            token, key=key, algorithms=[alg], issuer=issuer, audience=list(expected_audiences),
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except (JWTInvalidTokenError, ValueError, TypeError):
        raise InvalidTokenError("Token is invalid") from None
    sub = claims.get("sub")
    client_id = claims.get("client_id")
    if not isinstance(sub, str) or not isinstance(client_id, str) or not client_id.strip():
        raise InvalidTokenError("Token is not a user OAuth token")
    try:
        UUID(sub)
    except ValueError:
        raise InvalidTokenError("Token subject is invalid") from None
    if claims.get("role") != "authenticated" or claims.get("is_anonymous") is True:
        raise InvalidTokenError("Token is not an authenticated user token")
    if "user_id" in claims and claims["user_id"] != sub:
        raise InvalidTokenError("Token user identity is inconsistent")
    return SupabaseTokenIdentity(sub=sub, client_id=client_id)
