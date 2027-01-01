"""Supabase OAuth tokens must be verified and bound before MCP access."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Lock
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec, rsa
import jwt
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "api"))

from mcp_api.token_errors import InvalidTokenError
from mcp_api.config_validation import validate_startup_config
from mcp_api.hosted_wiring import PostgresIdentityStore, build_resource_config_from_env
from mcp_api.jwks_cache import JWKSCache
from mcp_api.oauth_metadata import AccountNotBoundError, SupabaseAccountBinder
from mcp_api.supabase_tokens import verify_supabase_oauth_token

ISSUER = "https://project-ref.supabase.co/auth/v1"
SUBJECT = str(uuid4())


class FakeStore:
    def get_account_id(self, *, issuer: str, subject: str) -> str | None:
        return "account-1" if (issuer, subject) == (ISSUER, SUBJECT) else None


def keys(algorithm: str):
    if algorithm == "ES256":
        private = ec.generate_private_key(ec.SECP256R1())
        jwk = json.loads(ECAlgorithm.to_jwk(private.public_key()))
    else:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    jwk.update({"kid": "test-kid", "alg": algorithm, "use": "sig"})
    return private, {"keys": [jwk]}


def mint(private, algorithm: str, **overrides):
    now = datetime.now(timezone.utc)
    claims = {
        "iss": ISSUER, "aud": "authenticated", "sub": SUBJECT, "user_id": SUBJECT,
        "role": "authenticated", "client_id": "client-123", "is_anonymous": False,
        "iat": int(now.timestamp()), "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    claims.update(overrides)
    return jwt.encode(claims, private, algorithm=algorithm, headers={"kid": "test-kid"})


@pytest.mark.parametrize("algorithm", ["ES256", "RS256"])
def test_verified_oauth_user_binds_to_account(algorithm):
    private, jwks = keys(algorithm)
    token = mint(private, algorithm)
    identity = verify_supabase_oauth_token(token, jwks=jwks, issuer=ISSUER)
    assert (identity.sub, identity.client_id) == (SUBJECT, "client-123")
    binder = SupabaseAccountBinder(issuer=ISSUER, jwks_cache=JWKSCache(static_jwks=jwks), identity_store=FakeStore())
    principal = binder.authenticate_header(f"Bearer {token}")
    assert principal.account_id == "account-1"
    assert principal.auth_method == "supabase"
    assert principal.scopes == frozenset()
    assert principal.client_id == "client-123"
    assert token not in repr(principal)


def test_desktop_tools_require_allowlisted_supabase_client(monkeypatch):
    from mcp_api import app as api_app
    from mcp_api.hosted_wiring import principal_context
    from mcp_api.oauth_metadata import AuthenticatedAccount

    monkeypatch.setenv("MCP_DESKTOP_CLIENT_IDS", "desktop-1")
    browser = principal_context.set(AuthenticatedAccount("account-1", "supabase", frozenset(), "browser-1"))
    try:
        assert api_app._desktop_client_allowed() is False
    finally:
        principal_context.reset(browser)
    desktop = principal_context.set(AuthenticatedAccount("account-1", "supabase", frozenset(), "desktop-1"))
    try:
        assert api_app._desktop_client_allowed() is True
    finally:
        principal_context.reset(desktop)


def test_first_supabase_login_provisions_one_account_under_race():
    """Two verified first logins converge through the identity unique key."""
    class Result:
        def __init__(self, row):
            self.row = row

        def fetchone(self):
            return self.row

    class FakeDB:
        def __init__(self):
            self.accounts = {}
            self.identities = {}
            self.lock = Lock()
            self.first_reads = 0
            self.first_read_barrier = Barrier(2)

        def __call__(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, query, params=None):
            sql = " ".join(query.split())
            if sql.startswith("SELECT i.account_id"):
                with self.lock:
                    self.first_reads += 1
                    read_no = self.first_reads
                    account_id = self.identities.get((params[0], params[1]))
                    row = {"account_id": account_id} if account_id in self.accounts and self.accounts[account_id] == "active" else None
                if read_no <= 2:
                    self.first_read_barrier.wait(timeout=5)
                return Result(row)
            if sql.startswith("INSERT INTO mcp.accounts"):
                account_id = uuid4()
                with self.lock:
                    self.accounts[account_id] = "active"
                return Result({"id": account_id})
            if sql.startswith("INSERT INTO mcp.identities"):
                account_id, issuer, subject = params
                with self.lock:
                    if (issuer, subject) in self.identities:
                        return Result(None)
                    self.identities[(issuer, subject)] = account_id
                return Result({"account_id": account_id})
            if sql.startswith("DELETE FROM mcp.accounts"):
                with self.lock:
                    self.accounts.pop(params[0], None)
                return Result(None)
            raise AssertionError(sql)

    fake_db = FakeDB()
    private, jwks = keys("ES256")
    token = mint(private, "ES256")
    binder = SupabaseAccountBinder(
        issuer=ISSUER,
        jwks_cache=JWKSCache(static_jwks=jwks),
        identity_store=PostgresIdentityStore(fake_db, auto_provision=True),
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        accounts = list(pool.map(lambda _: binder.authenticate_header(f"Bearer {token}").account_id, range(2)))
    assert accounts[0] == accounts[1]
    assert len(fake_db.accounts) == 1
    assert len(fake_db.identities) == 1
    assert binder.authenticate_header(f"Bearer {token}").account_id == accounts[0]


@pytest.mark.parametrize("overrides", [
    {"client_id": None}, {"role": "service_role"}, {"is_anonymous": True},
    {"aud": "other"}, {"iss": "https://other.supabase.co/auth/v1"},
    {"user_id": str(uuid4())}, {"sub": "not-a-uuid"},
])
def test_rejects_non_oauth_or_wrong_project_tokens(overrides):
    private, jwks = keys("ES256")
    with pytest.raises(InvalidTokenError):
        verify_supabase_oauth_token(mint(private, "ES256", **overrides), jwks=jwks, issuer=ISSUER)


def test_rejects_unbound_user_and_tampered_signature():
    private, jwks = keys("ES256")
    binder = SupabaseAccountBinder(issuer=ISSUER, jwks_cache=JWKSCache(static_jwks=jwks), identity_store=FakeStore())
    unbound = str(uuid4())
    with pytest.raises(AccountNotBoundError):
        binder.authenticate_header(f"Bearer {mint(private, 'ES256', sub=unbound, user_id=unbound)}")
    other_private, _ = keys("ES256")
    with pytest.raises(InvalidTokenError):
        binder.authenticate_header(f"Bearer {mint(other_private, 'ES256')}")


def test_supabase_resource_metadata_and_config():
    env = {
        "ENCRYPP_ENV": "production", "MCP_AUTH_MODE": "supabase",
        "MCP_RESOURCE_URL": "https://encrypp.com/mcp",
        "SUPABASE_PROJECT_URL": "https://project-ref.supabase.co",
        "SUPABASE_PUBLISHABLE_KEY": "sb_publishable_example",
    }
    config = build_resource_config_from_env(env)
    assert config.resource == "https://encrypp.com/mcp"
    assert config.authorization_servers == (ISSUER,)
    assert config.scopes_supported == ("openid", "email", "profile")
    assert validate_startup_config(env)["ok"] is True
    assert validate_startup_config({**env, "SUPABASE_PROJECT_URL": "http://localhost:54321"})["ok"] is False
    # Pre-hook authenticated audience stays valid with an upgrade warning.
    pre_hook = validate_startup_config(env)
    assert pre_hook["ok"] is True
    assert any("custom access-token" in w.lower() for w in pre_hook["warnings"])
    # Custom Encrypp MCP audience is valid once Supabase hook is configured.
    custom = validate_startup_config({**env, "SUPABASE_AUDIENCE": "https://mcp.encrypp.com/mcp"})
    assert custom["ok"] is True
    assert not custom["warnings"]
    assert validate_startup_config({**env, "SUPABASE_AUDIENCE": "invalid aud"})["ok"] is False


def test_custom_audience_rejects_website_or_other_app_tokens():
    private, jwks = keys("ES256")
    mcp_aud = "https://mcp.encrypp.com/mcp"
    # Website token (aud="authenticated") and third-party token must be rejected when strict MCP audience is active.
    with pytest.raises(InvalidTokenError):
        verify_supabase_oauth_token(mint(private, "ES256", aud="authenticated"), jwks=jwks, issuer=ISSUER, audience=mcp_aud)
    with pytest.raises(InvalidTokenError):
        verify_supabase_oauth_token(mint(private, "ES256", aud="https://other-app.example"), jwks=jwks, issuer=ISSUER, audience=mcp_aud)
    # Matching custom audience succeeds; transition list accepts both during hook rollout.
    ok = verify_supabase_oauth_token(mint(private, "ES256", aud=mcp_aud), jwks=jwks, issuer=ISSUER, audience=mcp_aud)
    assert ok.sub == SUBJECT
    transition = verify_supabase_oauth_token(
        mint(private, "ES256", aud="authenticated"),
        jwks=jwks,
        issuer=ISSUER,
        audience=(mcp_aud, "authenticated"),
    )
    assert transition.client_id == "client-123"


def test_rejects_expired_and_malformed_tokens():
    private, jwks = keys("RS256")
    expired = mint(private, "RS256", exp=int((datetime.now(timezone.utc) - timedelta(minutes=2)).timestamp()))
    with pytest.raises(InvalidTokenError):
        verify_supabase_oauth_token(expired, jwks=jwks, issuer=ISSUER)
    for bad in ("", "not-a-jwt", "a.b", "a.b.c.d", "abc def.ghi.jkl"):
        with pytest.raises(InvalidTokenError):
            verify_supabase_oauth_token(bad, jwks=jwks, issuer=ISSUER)


def test_hosted_request_authentication_uses_supabase_binder():
    from mcp_api import app as api_app

    private, jwks = keys("ES256")
    binder = SupabaseAccountBinder(issuer=ISSUER, jwks_cache=JWKSCache(static_jwks=jwks), identity_store=FakeStore())
    config = build_resource_config_from_env({
        "MCP_AUTH_MODE": "supabase", "MCP_RESOURCE_URL": "https://encrypp.com/mcp",
        "SUPABASE_PROJECT_URL": "https://project-ref.supabase.co",
    })
    previous = (api_app._state.auth_mode, api_app._state.resource_config, api_app._state.supabase_binder)
    try:
        api_app.configure_runtime(auth_mode="supabase", resource_config=config, supabase_binder=binder)
        principal, code, _headers = api_app.authenticate_request(f"Bearer {mint(private, 'ES256')}")
        assert code == 200 and principal.auth_method == "supabase"
        _principal, code, headers = api_app.authenticate_request(f"Bearer {mint(private, 'ES256', client_id=None)}")
        assert code == 401 and 'error="invalid_token"' in headers["WWW-Authenticate"]
        _principal, code, headers = api_app.authenticate_request("")
        assert code == 401 and "resource_metadata=" in headers["WWW-Authenticate"]
    finally:
        api_app._state.auth_mode, api_app._state.resource_config, api_app._state.supabase_binder = previous


def test_consent_ui_config_never_exposes_secret_key(monkeypatch):
    from fastapi.testclient import TestClient
    from mcp_api import app as api_app

    previous = api_app._state.auth_mode
    monkeypatch.setenv("SUPABASE_PROJECT_URL", "https://project-ref.supabase.co")
    host = {"host": api_app.ALLOWED_HOST}
    try:
        api_app.configure_runtime(auth_mode="supabase")
        client = TestClient(api_app.app)
        monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_secret_invalid")
        assert client.get("/oauth/config", headers=host).status_code == 503
        monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
        response = client.get("/oauth/config", headers=host)
        assert response.status_code == 200
        assert response.json() == {
            "project_url": "https://project-ref.supabase.co",
            "publishable_key": "sb_publishable_test",
        }
        assert response.headers["cache-control"] == "no-store"
    finally:
        api_app._state.auth_mode = previous
