"""Tests for GitHub App OAuth (state + PKCE), encryption, pagination, minting, and webhooks."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
from pathlib import Path
import sys
from uuid import UUID, uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "api"))

from mcp_api.github_service import (
    GitHubAppConfig,
    GitHubAppService,
    GitHubServiceError,
    TokenCipher,
    generate_pkce_pair,
    verify_github_webhook_signature,
)


def _generate_rsa_pem() -> bytes:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


class _FakeResult:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = rows

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class _FakeGHDB:
    def __init__(self) -> None:
        self.states: dict[str, dict] = {}
        self.tokens: dict[str, dict] = {}
        self.installations: dict[tuple[str, int], dict] = {}
        self.repos: dict[tuple[str, int, str, str], dict] = {}
        self.events: set[tuple[str, str]] = set()

    def __call__(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql: str, params=()):
        s = " ".join(sql.split())
        now = datetime.now(timezone.utc)
        if s.startswith("INSERT INTO mcp.github_oauth_states"):
            sh, acct, ver, ret, exp = params
            self.states[sh] = {"account_id": acct, "code_verifier": ver, "return_to": ret, "expires_at": exp, "used_at": None}
            return _FakeResult([])
        if s.startswith("UPDATE mcp.github_oauth_states SET used_at = now()"):
            sh = params[0]
            row = self.states.get(sh)
            if row and row["used_at"] is None and row["expires_at"] > now:
                row["used_at"] = now
                return _FakeResult([row])
            return _FakeResult([])
        if s.startswith("INSERT INTO mcp.github_user_tokens"):
            acct, uid, login, enc_a, enc_r, a_exp, r_exp, scopes = params
            self.tokens[str(acct)] = {
                "account_id": acct,
                "github_user_id": uid,
                "github_login": login,
                "encrypted_access_token": enc_a,
                "encrypted_refresh_token": enc_r,
                "access_token_expires_at": a_exp,
                "refresh_token_expires_at": r_exp,
                "scopes": scopes,
            }
            return _FakeResult([])
        if s.startswith("SELECT encrypted_access_token"):
            acct = str(params[0])
            row = self.tokens.get(acct)
            return _FakeResult([row] if row else [])
        if s.startswith("UPDATE mcp.github_user_tokens SET encrypted_access_token"):
            enc_a, enc_r, a_exp, acct = params
            row = self.tokens[str(acct)]
            row.update({"encrypted_access_token": enc_a, "encrypted_refresh_token": enc_r, "access_token_expires_at": a_exp})
            return _FakeResult([])
        if s.startswith("INSERT INTO mcp.github_installations"):
            acct, inst_id, login, atype, perms_json, status = params
            self.installations[(str(acct), int(inst_id))] = {
                "account_id": str(acct),
                "installation_id": int(inst_id),
                "github_account_login": login,
                "github_account_type": atype,
                "permissions": json.loads(perms_json),
                "status": status,
                "last_verified_at": now,
                "revoked_at": None,
            }
            return _FakeResult([])
        if s.startswith("INSERT INTO mcp.github_repo_grants"):
            acct, inst_id, owner, repo = params
            self.repos[(str(acct), int(inst_id), owner.lower(), repo.lower())] = {
                "account_id": str(acct),
                "installation_id": int(inst_id),
                "owner": owner,
                "repo": repo,
                "last_verified_at": now,
                "revoked_at": None,
            }
            return _FakeResult([])
        if s.startswith("SELECT owner, repo FROM mcp.github_repo_grants"):
            acct, inst_id = str(params[0]), int(params[1])
            return _FakeResult([r for r in self.repos.values() if r["account_id"] == acct and r["installation_id"] == inst_id and r["revoked_at"] is None])
        if s.startswith("SELECT installation_id FROM mcp.github_installations WHERE account_id = %s AND status <> 'revoked'"):
            acct = str(params[0])
            return _FakeResult([i for i in self.installations.values() if i["account_id"] == acct and i["status"] != "revoked"])
        if s.startswith("SELECT installation_id, github_account_login"):
            acct = str(params[0])
            return _FakeResult([i for i in self.installations.values() if i["account_id"] == acct])
        if s.startswith("UPDATE mcp.github_installations SET status = 'revoked', revoked_at = now() WHERE account_id = %s AND installation_id = %s"):
            acct, inst_id = str(params[0]), int(params[1])
            row = self.installations.get((acct, inst_id))
            if row:
                row["status"] = "revoked"
                row["revoked_at"] = now
                return _FakeResult([row])
            return _FakeResult([])
        if s.startswith("UPDATE mcp.github_installations SET status = 'revoked', revoked_at = now() WHERE installation_id = %s"):
            inst_id = int(params[0])
            for row in self.installations.values():
                if row["installation_id"] == inst_id:
                    row["status"] = "revoked"
                    row["revoked_at"] = now
            return _FakeResult([])
        if s.startswith("UPDATE mcp.github_repo_grants SET revoked_at = now() WHERE installation_id = %s AND lower(owner)"):
            inst_id, owner, repo = int(params[0]), params[1].lower(), params[2].lower()
            for row in self.repos.values():
                if row["installation_id"] == inst_id and row["owner"].lower() == owner and row["repo"].lower() == repo:
                    row["revoked_at"] = now
            return _FakeResult([])
        if s.startswith("UPDATE mcp.github_repo_grants SET revoked_at = now() WHERE installation_id = %s AND revoked_at IS NULL"):
            inst_id = int(params[0])
            for row in self.repos.values():
                if row["installation_id"] == inst_id and row["revoked_at"] is None:
                    row["revoked_at"] = now
            return _FakeResult([])
        if s.startswith("UPDATE mcp.github_repo_grants SET revoked_at = now() WHERE lower(owner)"):
            owner, repo = params[0].lower(), params[1].lower()
            for row in self.repos.values():
                if row["owner"].lower() == owner and row["repo"].lower() == repo:
                    row["revoked_at"] = now
            return _FakeResult([])
        if s.startswith("DELETE FROM mcp.github_user_tokens WHERE github_user_id"):
            uid = int(params[0])
            affected = []
            for k, row in list(self.tokens.items()):
                if row["github_user_id"] == uid:
                    affected.append({"account_id": row["account_id"]})
                    del self.tokens[k]
            return _FakeResult(affected)
        if s.startswith("UPDATE mcp.github_installations SET status = 'revoked', revoked_at = now() WHERE account_id = %s"):
            acct = str(params[0])
            for row in self.installations.values():
                if row["account_id"] == acct:
                    row["status"] = "revoked"
                    row["revoked_at"] = now
            return _FakeResult([])
        if s.startswith("UPDATE mcp.github_repo_grants SET revoked_at = now() WHERE account_id = %s AND revoked_at IS NULL"):
            acct = str(params[0])
            for row in self.repos.values():
                if row["account_id"] == acct and row["revoked_at"] is None:
                    row["revoked_at"] = now
            return _FakeResult([])
        if s.startswith("INSERT INTO mcp.webhook_events"):
            ev_id, ev_type = params
            if ("github", ev_id) in self.events:
                return _FakeResult([])
            self.events.add(("github", ev_id))
            return _FakeResult([{"event_id": ev_id}])
        return _FakeResult([])


def test_token_cipher_aad_isolation_and_pkce() -> None:
    key = TokenCipher.generate_key_base64()
    cipher = TokenCipher.from_base64(key)
    blob = cipher.encrypt("ghu_FAKE_TOKEN_123456", aad="acct-a")
    assert b"ghu_FAKE" not in blob
    assert cipher.decrypt(blob, aad="acct-a") == "ghu_FAKE_TOKEN_123456"
    with pytest.raises(Exception):
        cipher.decrypt(blob, aad="acct-b")

    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43 and len(challenge) >= 43 and verifier != challenge


@pytest.mark.parametrize("next_url", [
    "https://api.github.com.attacker.invalid/user/installations?page=2",
    "https://api.github.com@attacker.invalid/user/installations?page=2",
    "http://api.github.com/user/installations?page=2",
])
def test_pagination_rejects_token_exfiltration_urls(next_url: str) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, headers={"Link": f'<{next_url}>; rel="next"'}, json={"installations": []})

    cfg = GitHubAppConfig()
    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
        svc = GitHubAppService(cfg, db_factory=lambda: None, http_client=client)
        with pytest.raises(GitHubServiceError) as exc:
            svc._get_paginated(client, "https://api.github.com/user/installations", "fake-token", "installations")
    assert exc.value.code == "invalid_pagination_url"
    assert len(requests) == 1


def test_repository_access_revalidation_uses_current_user_installation_repos(monkeypatch: pytest.MonkeyPatch) -> None:
    accessible = True
    installation_active = True

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/user/installations":
            installations = ([{"id": 101, "permissions": {"contents": "read", "metadata": "read"}}]
                             if installation_active else [])
            return httpx.Response(200, json={"installations": installations})
        assert request.url.path == "/user/installations/101/repositories"
        assert request.headers["Authorization"] == "Bearer fake-user-token"
        repos = [{"full_name": "acme/private"}] if accessible else []
        return httpx.Response(200, json={"repositories": repos})

    db = _FakeGHDB()
    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
        svc = GitHubAppService(GitHubAppConfig(), db_factory=db, http_client=client)
        monkeypatch.setattr(svc, "_get_or_rotate_user_token", lambda _account_id: "fake-user-token")
        account_id = str(uuid4())
        assert svc.revalidate_repository_access(
            account_id=account_id, installation_id=101, owner="acme", repo="private"
        ) is True
        accessible = False
        assert svc.revalidate_repository_access(
            account_id=account_id, installation_id=101, owner="acme", repo="private"
        ) is False
        accessible = True
        installation_active = False
        assert svc.revalidate_repository_access(
            account_id=account_id, installation_id=101, owner="acme", repo="private"
        ) is False


def test_github_oauth_pagination_mint_and_webhook_revocation() -> None:
    db = _FakeGHDB()
    cipher = TokenCipher.from_base64(TokenCipher.generate_key_base64())
    webhook_secret = b"whsec_fake_github_test"
    priv_pem = _generate_rsa_pem()

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login/oauth/access_token":
            body = json.loads(request.content.decode())
            if body.get("grant_type") == "refresh_token":
                return httpx.Response(200, json={"access_token": "ghu_ROTATED_TOKEN", "refresh_token": "ghr_NEW", "expires_in": 3600})
            assert body.get("code_verifier")
            return httpx.Response(200, json={"access_token": "ghu_INITIAL_TOKEN", "refresh_token": "ghr_INIT", "expires_in": 3600})
        if path == "/user":
            return httpx.Response(200, json={"id": 42, "login": "alice"})
        if path == "/user/installations":
            if request.url.params.get("page") == "2":
                return httpx.Response(200, json={
                    "installations": [
                        {"id": 202, "account": {"login": "bad-org", "type": "Organization"}, "permissions": {"contents": "write", "metadata": "read"}},
                    ]
                })
            return httpx.Response(
                200,
                headers={"Link": '<https://api.github.com/user/installations?page=2>; rel="next"'},
                json={
                    "installations": [
                        {"id": 101, "account": {"login": "acme-org", "type": "Organization"}, "permissions": {"contents": "read", "metadata": "read"}},
                    ]
                },
            )
        if path == "/user/installations/101/repositories":
            return httpx.Response(200, json={"repositories": [{"full_name": "acme-org/app-one"}, {"full_name": "acme-org/app-two"}]})
        if path == "/app/installations/101/access_tokens":
            body = json.loads(request.content.decode())
            assert body["repositories"] == ["app-one"]
            assert body["permissions"] == {"contents": "read", "metadata": "read"}
            return httpx.Response(201, json={"token": "ghs_SCOPED_FAKE_TOKEN", "permissions": {"contents": "read", "metadata": "read"}})
        return httpx.Response(404)

    cfg = GitHubAppConfig(
        app_id="12345",
        private_key_pem=priv_pem,
        client_id="Iv1.fake",
        client_secret="fake-secret",
        webhook_secret=webhook_secret,
        callback_url="https://mcp.example.com/github/callback",
        token_cipher=cipher,
    )
    svc = GitHubAppService(cfg, db_factory=db, http_client=httpx.Client(transport=httpx.MockTransport(handler)))

    acct_a = str(uuid4())
    acct_b = str(uuid4())
    start = svc.start_oauth_connect(account_id=acct_a, return_to="/dashboard")
    assert "code_challenge_method=S256" in start["authorize_url"]

    cb = svc.handle_oauth_callback(code="code-123", state=start["state"])
    assert cb["linked"] is True
    assert cb["installations_synced"] == 1  # write-perm installation 202 was rejected!
    assert cb["repositories_synced"] == 2

    # State cannot be replayed.
    with pytest.raises(GitHubServiceError) as exc:
        svc.handle_oauth_callback(code="code-123", state=start["state"])
    assert exc.value.code == "invalid_oauth_state"

    # Cross-account isolation: Account B sees zero installations.
    assert svc.list_installations(account_id=acct_b) == []
    assert len(svc.list_installations(account_id=acct_a)) == 1

    # Mint minimum-scope single-repo installation token.
    tok = svc.mint_installation_token(101, "acme-org", "app-one")
    assert tok == "ghs_SCOPED_FAKE_TOKEN"

    # Force expiry and verify token rotation.
    db.tokens[acct_a]["access_token_expires_at"] = datetime.now(timezone.utc) - timedelta(minutes=5)
    assert svc._get_or_rotate_user_token(acct_a) == "ghu_ROTATED_TOKEN"

    # Webhook signature check fails closed.
    raw = json.dumps({"action": "removed", "installation": {"id": 101}, "repositories_removed": [{"full_name": "acme-org/app-two"}]}).encode()
    assert not verify_github_webhook_signature(raw_body=raw, signature_header="sha256=deadbeef", webhook_secret=webhook_secret)
    sig = "sha256=" + hmac.new(webhook_secret, raw, sha256).hexdigest()

    res1 = svc.process_webhook(raw_body=raw, signature_header=sig, event_type="installation_repositories", delivery_id="deliv-1")
    assert res1["accepted"] is True and res1["duplicate"] is False
    assert db.repos[(acct_a, 101, "acme-org", "app-two")]["revoked_at"] is not None
    assert db.repos[(acct_a, 101, "acme-org", "app-one")]["revoked_at"] is None

    # Replay is idempotent.
    res2 = svc.process_webhook(raw_body=raw, signature_header=sig, event_type="installation_repositories", delivery_id="deliv-1")
    assert res2["duplicate"] is True

    # Full authorization revocation wipes tokens and revokes installations.
    rev_raw = json.dumps({"action": "revoked", "sender": {"id": 42}}).encode()
    rev_sig = "sha256=" + hmac.new(webhook_secret, rev_raw, sha256).hexdigest()
    svc.process_webhook(raw_body=rev_raw, signature_header=rev_sig, event_type="github_app_authorization", delivery_id="deliv-2")
    assert acct_a not in db.tokens
    assert db.installations[(acct_a, 101)]["status"] == "revoked"
