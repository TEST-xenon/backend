"""GitHub App OAuth (state + PKCE), encrypted token storage, webhook revocation,
paginated installation/repo sync, and minimum-scope installation-token minting.

No real credentials exist in source. Configure via environment variables and
secret files. ``api_base_url`` and ``oauth_base_url`` default to GitHub's
official HTTPS endpoints and may be overridden only for isolated local testing.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import secrets
from typing import Any
from urllib.parse import urlencode, urlsplit
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import httpx

from mcp_api.github_app import (
    MINIMUM_READ_ONLY_PERMISSIONS,
    GitHubAuthorizationError,
    build_app_jwt,
    build_installation_token_request,
    validate_read_only_permissions,
)
from mcp_api.github_target import GitHubTarget

DEFAULT_GITHUB_API_BASE = "https://api.github.com"
DEFAULT_GITHUB_OAUTH_BASE = "https://github.com"
OAUTH_STATE_TTL_SECONDS = 600
MAX_PAGINATION_PAGES = 20


class GitHubServiceError(Exception):
    """Safe error raised by GitHub App integration operations."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class TokenCipher:
    """AES-256-GCM envelope for encrypting GitHub OAuth tokens at rest in Postgres."""

    _VERSION = b"\x01"

    def __init__(self, key_bytes: bytes) -> None:
        if len(key_bytes) != 32:
            raise ValueError("Token encryption key must be exactly 32 bytes (AES-256)")
        self._aead = AESGCM(key_bytes)

    @classmethod
    def from_base64(cls, encoded: str) -> TokenCipher:
        raw = base64.urlsafe_b64decode(encoded.strip().encode("ascii"))
        return cls(raw)

    @classmethod
    def generate_key_base64(cls) -> str:
        return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")

    def encrypt(self, plaintext: str, *, aad: str = "") -> bytes:
        nonce = secrets.token_bytes(12)
        ct = self._aead.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8") or None)
        return self._VERSION + nonce + ct

    def decrypt(self, blob: bytes, *, aad: str = "") -> str:
        if not isinstance(blob, (bytes, bytearray, memoryview)):
            raise ValueError("Encrypted token must be bytes")
        data = bytes(blob)
        if len(data) < 1 + 12 + 16 or data[0:1] != self._VERSION:
            raise ValueError("Unsupported encrypted token format")
        nonce = data[1:13]
        ct = data[13:]
        pt = self._aead.decrypt(nonce, ct, aad.encode("utf-8") or None)
        return pt.decode("utf-8")


@dataclass(frozen=True, slots=True)
class GitHubAppConfig:
    app_id: str | None = None
    private_key_pem: bytes | None = None
    client_id: str | None = None
    client_secret: str | None = None
    webhook_secret: bytes | None = None
    callback_url: str | None = None
    api_base_url: str = DEFAULT_GITHUB_API_BASE
    oauth_base_url: str = DEFAULT_GITHUB_OAUTH_BASE
    token_cipher: TokenCipher | None = None

    @property
    def is_oauth_configured(self) -> bool:
        return bool(self.client_id and self.client_secret and self.callback_url and self.token_cipher)

    @property
    def is_app_auth_configured(self) -> bool:
        return bool(self.app_id and self.private_key_pem)

    @property
    def is_webhook_configured(self) -> bool:
        return bool(self.webhook_secret)


def _read_secret_file(env: Mapping[str, str], key: str) -> bytes | None:
    path = env.get(key, "").strip()
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    return p.read_bytes().strip()


def load_github_config_from_env(env: Mapping[str, str] = os.environ) -> GitHubAppConfig:
    pk = _read_secret_file(env, "GITHUB_APP_PRIVATE_KEY_FILE")
    cs = _read_secret_file(env, "GITHUB_APP_CLIENT_SECRET_FILE")
    ws = _read_secret_file(env, "GITHUB_APP_WEBHOOK_SECRET_FILE")
    enc_raw = _read_secret_file(env, "GITHUB_TOKEN_ENCRYPTION_KEY_FILE")
    cipher = TokenCipher.from_base64(enc_raw.decode("ascii")) if enc_raw else None
    return GitHubAppConfig(
        app_id=env.get("GITHUB_APP_ID", "").strip() or None,
        private_key_pem=pk,
        client_id=env.get("GITHUB_APP_CLIENT_ID", "").strip() or None,
        client_secret=cs.decode("utf-8") if cs else None,
        webhook_secret=ws,
        callback_url=env.get("GITHUB_APP_CALLBACK_URL", "").strip() or None,
        api_base_url=env.get("GITHUB_API_BASE_URL", DEFAULT_GITHUB_API_BASE).strip().rstrip("/"),
        oauth_base_url=env.get("GITHUB_OAUTH_BASE_URL", DEFAULT_GITHUB_OAUTH_BASE).strip().rstrip("/"),
        token_cipher=cipher,
    )


def generate_pkce_pair() -> tuple[str, str]:
    """Return ``(code_verifier, code_challenge_s256)`` per RFC 7636."""
    verifier = secrets.token_urlsafe(48)
    digest = sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def verify_github_webhook_signature(
    *,
    raw_body: bytes,
    signature_header: str,
    webhook_secret: bytes,
) -> bool:
    """Verify ``X-Hub-Signature-256`` using constant-time HMAC-SHA256."""
    if not webhook_secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(webhook_secret, raw_body, sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def _parse_next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    for part in link_header.split(","):
        segments = [s.strip() for s in part.split(";")]
        if len(segments) >= 2 and 'rel="next"' in segments[1]:
            url = segments[0]
            if url.startswith("<") and url.endswith(">"):
                return url[1:-1]
    return None


class GitHubAppService:
    """Coordinates GitHub OAuth linking, paginated sync, webhooks, and token minting."""

    def __init__(
        self,
        config: GitHubAppConfig,
        *,
        db_factory: Any,
        http_client: Any = None,
    ) -> None:
        self.config = config
        self._db_factory = db_factory
        self._http = http_client

    def _client(self) -> httpx.Client:
        if self._http is not None:
            return self._http
        return httpx.Client(follow_redirects=False, timeout=15.0)

    def _github_headers(self, bearer_token: str) -> dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {bearer_token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    # --- OAuth Authorization (state + PKCE) ---

    def start_oauth_connect(self, *, account_id: str, return_to: str = "") -> dict[str, str]:
        if not self.config.is_oauth_configured:
            raise GitHubServiceError("github_oauth_not_configured", "GitHub OAuth is not configured.", 503)
        state = secrets.token_urlsafe(32)
        state_hash = sha256(state.encode("ascii")).hexdigest()
        verifier, challenge = generate_pkce_pair()
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=OAUTH_STATE_TTL_SECONDS)
        with self._db_factory() as conn:
            conn.execute(
                """INSERT INTO mcp.github_oauth_states
                   (state_hash, account_id, code_verifier, return_to, expires_at)
                   VALUES (%s, %s, %s, %s, %s)""",
                (state_hash, UUID(account_id), verifier, return_to[:256] or None, expires_at),
            )
        params = urlencode(
            {
                "client_id": self.config.client_id,
                "redirect_uri": self.config.callback_url,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return {
            "authorize_url": f"{self.config.oauth_base_url}/login/oauth/authorize?{params}",
            "state": state,
            "expires_at": expires_at.isoformat(),
        }

    def handle_oauth_callback(self, *, code: str, state: str) -> dict[str, Any]:
        if not self.config.is_oauth_configured:
            raise GitHubServiceError("github_oauth_not_configured", "GitHub OAuth is not configured.", 503)
        if not code or len(code) > 512 or not state or len(state) > 256:
            raise GitHubServiceError("invalid_input", "Missing or invalid OAuth callback parameters.", 400)

        state_hash = sha256(state.encode("ascii")).hexdigest()
        with self._db_factory() as conn:
            row = conn.execute(
                """UPDATE mcp.github_oauth_states
                      SET used_at = now()
                    WHERE state_hash = %s
                      AND used_at IS NULL
                      AND expires_at > now()
                RETURNING account_id, code_verifier, return_to""",
                (state_hash,),
            ).fetchone()
        if row is None:
            raise GitHubServiceError("invalid_oauth_state", "OAuth state is invalid, expired, or already used.", 403)

        account_id = str(row["account_id"])
        code_verifier = str(row["code_verifier"])

        token_url = f"{self.config.oauth_base_url}/login/oauth/access_token"
        payload = {
            "client_id": self.config.client_id,
            "client_secret": self.config.client_secret,
            "code": code,
            "redirect_uri": self.config.callback_url,
            "code_verifier": code_verifier,
        }
        client = self._client()
        owns_client = self._http is None
        try:
            resp = client.post(
                token_url,
                json=payload,
                headers={"Accept": "application/json"},
            )
            if resp.status_code != 200:
                raise GitHubServiceError("github_token_exchange_failed", "Failed to exchange GitHub OAuth code.", 502)
            data = resp.json()
            access_token = data.get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise GitHubServiceError("github_token_exchange_failed", "GitHub did not return an access token.", 502)
            refresh_token = data.get("refresh_token")
            expires_in = data.get("expires_in")
            refresh_expires_in = data.get("refresh_token_expires_in")
            scopes = str(data.get("scope") or "")

            now = datetime.now(timezone.utc)
            access_exp = now + timedelta(seconds=int(expires_in)) if isinstance(expires_in, int) and expires_in > 0 else None
            refresh_exp = (
                now + timedelta(seconds=int(refresh_expires_in))
                if isinstance(refresh_expires_in, int) and refresh_expires_in > 0
                else None
            )

            # Identify the GitHub user (no token ever returned to caller).
            user_resp = client.get(
                f"{self.config.api_base_url}/user",
                headers=self._github_headers(access_token),
            )
            if user_resp.status_code != 200:
                raise GitHubServiceError("github_user_fetch_failed", "Could not verify GitHub user identity.", 502)
            user_data = user_resp.json()
            github_user_id = int(user_data["id"]) if user_data.get("id") is not None else None
            github_login = str(user_data.get("login") or "")[:100]

            assert self.config.token_cipher is not None
            enc_access = self.config.token_cipher.encrypt(access_token, aad=account_id)
            enc_refresh = (
                self.config.token_cipher.encrypt(refresh_token, aad=account_id)
                if isinstance(refresh_token, str) and refresh_token
                else None
            )
            with self._db_factory() as conn:
                conn.execute(
                    """INSERT INTO mcp.github_user_tokens
                       (account_id, github_user_id, github_login, encrypted_access_token,
                        encrypted_refresh_token, access_token_expires_at, refresh_token_expires_at,
                        scopes, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now())
                       ON CONFLICT (account_id) DO UPDATE SET
                         github_user_id = EXCLUDED.github_user_id,
                         github_login = EXCLUDED.github_login,
                         encrypted_access_token = EXCLUDED.encrypted_access_token,
                         encrypted_refresh_token = EXCLUDED.encrypted_refresh_token,
                         access_token_expires_at = EXCLUDED.access_token_expires_at,
                         refresh_token_expires_at = EXCLUDED.refresh_token_expires_at,
                         scopes = EXCLUDED.scopes,
                         updated_at = now()""",
                    (
                        UUID(account_id),
                        github_user_id,
                        github_login,
                        enc_access,
                        enc_refresh,
                        access_exp,
                        refresh_exp,
                        scopes,
                    ),
                )
        finally:
            if owns_client:
                client.close()

        sync_summary = self.sync_user_installations(account_id=account_id)
        return {
            "linked": True,
            "github_login": github_login,
            "installations_synced": sync_summary["installations_synced"],
            "repositories_synced": sync_summary["repositories_synced"],
            "return_to": row.get("return_to") or "",
        }

    # --- Token retrieval & rotation ---

    def _get_or_rotate_user_token(self, account_id: str) -> str:
        if self.config.token_cipher is None:
            raise GitHubServiceError("github_oauth_not_configured", "Token encryption is not configured.", 503)
        with self._db_factory() as conn:
            row = conn.execute(
                """SELECT encrypted_access_token, encrypted_refresh_token,
                          access_token_expires_at, refresh_token_expires_at
                     FROM mcp.github_user_tokens
                    WHERE account_id = %s""",
                (UUID(account_id),),
            ).fetchone()
        if row is None:
            raise GitHubServiceError("github_not_linked", "No GitHub account is linked.", 404)

        now = datetime.now(timezone.utc)
        exp = row.get("access_token_expires_at")
        needs_refresh = exp is not None and exp <= now + timedelta(seconds=60)
        if not needs_refresh:
            return self.config.token_cipher.decrypt(row["encrypted_access_token"], aad=account_id)

        enc_refresh = row.get("encrypted_refresh_token")
        if not enc_refresh:
            raise GitHubServiceError("github_token_expired", "GitHub access token expired; reconnect required.", 401)
        refresh_token = self.config.token_cipher.decrypt(enc_refresh, aad=account_id)
        return self._rotate_user_token(account_id=account_id, refresh_token=refresh_token)

    def _rotate_user_token(self, *, account_id: str, refresh_token: str) -> str:
        assert self.config.token_cipher is not None
        client = self._client()
        owns_client = self._http is None
        try:
            resp = client.post(
                f"{self.config.oauth_base_url}/login/oauth/access_token",
                json={
                    "client_id": self.config.client_id,
                    "client_secret": self.config.client_secret,
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                },
                headers={"Accept": "application/json"},
            )
            if resp.status_code != 200:
                raise GitHubServiceError("github_token_refresh_failed", "Failed to rotate GitHub user token.", 401)
            data = resp.json()
            new_access = data.get("access_token")
            if not isinstance(new_access, str) or not new_access:
                raise GitHubServiceError("github_token_refresh_failed", "GitHub did not return a rotated token.", 401)
            new_refresh = data.get("refresh_token") or refresh_token
            expires_in = data.get("expires_in")
            now = datetime.now(timezone.utc)
            access_exp = now + timedelta(seconds=int(expires_in)) if isinstance(expires_in, int) and expires_in > 0 else None
            with self._db_factory() as conn:
                conn.execute(
                    """UPDATE mcp.github_user_tokens
                          SET encrypted_access_token = %s,
                              encrypted_refresh_token = %s,
                              access_token_expires_at = %s,
                              updated_at = now()
                        WHERE account_id = %s""",
                    (
                        self.config.token_cipher.encrypt(new_access, aad=account_id),
                        self.config.token_cipher.encrypt(new_refresh, aad=account_id),
                        access_exp,
                        UUID(account_id),
                    ),
                )
            return new_access
        finally:
            if owns_client:
                client.close()

    # --- Paginated installation & repository sync ---

    def _get_paginated(self, client: httpx.Client, url: str, token: str, key: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        next_url: str | None = url
        base = urlsplit(self.config.api_base_url)
        base_path = base.path.rstrip("/")
        pages = 0
        while next_url and pages < MAX_PAGINATION_PAGES:
            pages += 1
            target = urlsplit(next_url)
            if (target.scheme != base.scheme or target.netloc != base.netloc
                    or target.username is not None or target.password is not None
                    or not target.path.startswith(base_path + "/")):
                raise GitHubServiceError("invalid_pagination_url", "Unexpected pagination URL host.", 502)
            resp = client.get(next_url, headers=self._github_headers(token))
            if resp.status_code != 200:
                raise GitHubServiceError("github_api_error", "GitHub API request failed.", 502)
            body = resp.json()
            batch = body.get(key)
            if isinstance(batch, list):
                items.extend(entry for entry in batch if isinstance(entry, dict))
            next_url = _parse_next_link(resp.headers.get("link"))
        return items

    def sync_user_installations(self, *, account_id: str) -> dict[str, int]:
        token = self._get_or_rotate_user_token(account_id)
        acct_uuid = UUID(account_id)
        client = self._client()
        owns_client = self._http is None
        installations_synced = 0
        repos_synced = 0
        active_installation_ids: set[int] = set()
        try:
            installations = self._get_paginated(
                client,
                f"{self.config.api_base_url}/user/installations?per_page=100",
                token,
                "installations",
            )
            with self._db_factory() as conn:
                for inst in installations:
                    inst_id = int(inst["id"])
                    acct_info = inst.get("account") or {}
                    login = str(acct_info.get("login") or "unknown")[:100]
                    raw_type = str(acct_info.get("type") or "User").lower()
                    acct_type = "organization" if raw_type == "organization" else "user"
                    perms = inst.get("permissions") or {}
                    try:
                        validate_read_only_permissions(perms)
                    except GitHubAuthorizationError:
                        # Fail closed: do not link installations with write/excessive permissions.
                        continue
                    suspended = inst.get("suspended_at") is not None
                    status = "suspended" if suspended else "active"
                    active_installation_ids.add(inst_id)
                    conn.execute(
                        """INSERT INTO mcp.github_installations
                           (account_id, installation_id, github_account_login, github_account_type,
                            permissions, status, last_verified_at, revoked_at)
                           VALUES (%s, %s, %s, %s, %s, %s, now(), NULL)
                           ON CONFLICT (account_id, installation_id) DO UPDATE SET
                             github_account_login = EXCLUDED.github_account_login,
                             github_account_type = EXCLUDED.github_account_type,
                             permissions = EXCLUDED.permissions,
                             status = EXCLUDED.status,
                             last_verified_at = now(),
                             revoked_at = NULL""",
                        (acct_uuid, inst_id, login, acct_type, json.dumps(perms), status),
                    )
                    installations_synced += 1

                    repos = self._get_paginated(
                        client,
                        f"{self.config.api_base_url}/user/installations/{inst_id}/repositories?per_page=100",
                        token,
                        "repositories",
                    )
                    seen_repos: set[tuple[str, str]] = set()
                    for repo in repos:
                        full_name = str(repo.get("full_name") or "")
                        if "/" not in full_name:
                            continue
                        owner, repo_name = full_name.split("/", 1)
                        seen_repos.add((owner.lower(), repo_name.lower()))
                        conn.execute(
                            """INSERT INTO mcp.github_repo_grants
                               (account_id, installation_id, owner, repo, last_verified_at, revoked_at)
                               VALUES (%s, %s, %s, %s, now(), NULL)
                               ON CONFLICT (account_id, installation_id, owner, repo) DO UPDATE SET
                                 last_verified_at = now(),
                                 revoked_at = NULL""",
                            (acct_uuid, inst_id, owner, repo_name),
                        )
                        repos_synced += 1

                    # Revoke any previously linked repos under this installation no longer accessible.
                    existing_repos = conn.execute(
                        """SELECT owner, repo FROM mcp.github_repo_grants
                            WHERE account_id = %s AND installation_id = %s AND revoked_at IS NULL""",
                        (acct_uuid, inst_id),
                    ).fetchall()
                    for er in existing_repos:
                        if (er["owner"].lower(), er["repo"].lower()) not in seen_repos:
                            conn.execute(
                                """UPDATE mcp.github_repo_grants
                                      SET revoked_at = now()
                                    WHERE account_id = %s AND installation_id = %s
                                      AND lower(owner) = lower(%s) AND lower(repo) = lower(%s)""",
                                (acct_uuid, inst_id, er["owner"], er["repo"]),
                            )

                # Revoke installations previously linked to this account but no longer accessible.
                existing_insts = conn.execute(
                    """SELECT installation_id FROM mcp.github_installations
                        WHERE account_id = %s AND status <> 'revoked'""",
                    (acct_uuid,),
                ).fetchall()
                for ei in existing_insts:
                    if int(ei["installation_id"]) not in active_installation_ids:
                        conn.execute(
                            """UPDATE mcp.github_installations
                                  SET status = 'revoked', revoked_at = now()
                                WHERE account_id = %s AND installation_id = %s""",
                            (acct_uuid, int(ei["installation_id"])),
                        )
                        conn.execute(
                            """UPDATE mcp.github_repo_grants
                                  SET revoked_at = now()
                                WHERE account_id = %s AND installation_id = %s AND revoked_at IS NULL""",
                            (acct_uuid, int(ei["installation_id"])),
                        )
        finally:
            if owns_client:
                client.close()
        return {
            "installations_synced": installations_synced,
            "repositories_synced": repos_synced,
        }

    def revalidate_repository_access(
        self, *, account_id: str, installation_id: int, owner: str, repo: str
    ) -> bool:
        """Check the user's current GitHub App access before a scan or result read.

        GitHub's user-installation repository list is the intersection of the
        installation and this user's repository access. A cached grant alone
        cannot establish that access has not since been revoked.
        """
        token = self._get_or_rotate_user_token(account_id)
        client = self._client()
        owns_client = self._http is None
        try:
            try:
                installations = self._get_paginated(
                    client,
                    f"{self.config.api_base_url}/user/installations?per_page=100",
                    token,
                    "installations",
                )
                current_inst = next(
                    (inst for inst in installations if inst.get("id") == installation_id), None
                )
                if current_inst is None or current_inst.get("suspended_at") is not None:
                    return False
                try:
                    validate_read_only_permissions(current_inst.get("permissions") or {})
                except GitHubAuthorizationError:
                    return False
                repos = self._get_paginated(
                    client,
                    f"{self.config.api_base_url}/user/installations/{installation_id}/repositories?per_page=100",
                    token,
                    "repositories",
                )
            except GitHubServiceError as exc:
                if exc.code != "github_api_error":
                    raise
                return False
        finally:
            if owns_client:
                client.close()
        full_name = f"{owner}/{repo}".casefold()
        allowed = any(str(entry.get("full_name") or "").casefold() == full_name for entry in repos)
        if allowed:
            with self._db_factory() as conn:
                conn.execute(
                    """UPDATE mcp.github_installations
                          SET last_verified_at = now(), permissions = %s
                        WHERE account_id = %s AND installation_id = %s
                          AND status = 'active' AND revoked_at IS NULL""",
                    (json.dumps(current_inst["permissions"]), UUID(account_id), installation_id),
                )
                conn.execute(
                    """UPDATE mcp.github_repo_grants SET last_verified_at = now()
                        WHERE account_id = %s AND installation_id = %s
                          AND lower(owner) = lower(%s) AND lower(repo) = lower(%s)
                          AND revoked_at IS NULL""",
                    (UUID(account_id), installation_id, owner, repo),
                )
        return allowed

    def list_installations(self, *, account_id: str) -> list[dict[str, Any]]:
        acct_uuid = UUID(account_id)
        with self._db_factory() as conn:
            insts = conn.execute(
                """SELECT installation_id, github_account_login, github_account_type,
                          permissions, status, last_verified_at, revoked_at
                     FROM mcp.github_installations
                    WHERE account_id = %s
                    ORDER BY installation_id ASC""",
                (acct_uuid,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for inst in insts:
                repos = conn.execute(
                    """SELECT owner, repo, last_verified_at, revoked_at
                         FROM mcp.github_repo_grants
                        WHERE account_id = %s AND installation_id = %s AND revoked_at IS NULL
                        ORDER BY lower(owner), lower(repo)""",
                    (acct_uuid, inst["installation_id"]),
                ).fetchall()
                out.append(
                    {
                        "installation_id": int(inst["installation_id"]),
                        "github_account_login": inst["github_account_login"],
                        "github_account_type": inst["github_account_type"],
                        "permissions": inst["permissions"],
                        "status": inst["status"],
                        "last_verified_at": inst["last_verified_at"].isoformat() if inst["last_verified_at"] else None,
                        "revoked_at": inst["revoked_at"].isoformat() if inst["revoked_at"] else None,
                        "repositories": [f"{r['owner']}/{r['repo']}" for r in repos],
                    }
                )
            return out

    def disconnect_installation(self, *, account_id: str, installation_id: int) -> bool:
        acct_uuid = UUID(account_id)
        with self._db_factory() as conn:
            row = conn.execute(
                """UPDATE mcp.github_installations
                      SET status = 'revoked', revoked_at = now()
                    WHERE account_id = %s AND installation_id = %s
                RETURNING installation_id""",
                (acct_uuid, installation_id),
            ).fetchone()
            conn.execute(
                """UPDATE mcp.github_repo_grants
                      SET revoked_at = now()
                    WHERE account_id = %s AND installation_id = %s AND revoked_at IS NULL""",
                (acct_uuid, installation_id),
            )
            return row is not None

    # --- Minimum-scope installation token minting ---

    def mint_installation_token(self, installation_id: int, owner: str, repo: str) -> str:
        """Mint a short-lived single-repository read-only GitHub App installation token."""
        if not self.config.is_app_auth_configured:
            raise GitHubServiceError("github_app_not_configured", "GitHub App private key is not configured.", 503)
        assert self.config.app_id is not None and self.config.private_key_pem is not None
        app_jwt = build_app_jwt(
            app_id=self.config.app_id,
            private_key_pem=self.config.private_key_pem,
            ttl_seconds=540,
        )
        target = GitHubTarget(owner=owner, repo=repo, canonical_url=f"https://github.com/{owner}/{repo}")
        path, body = build_installation_token_request(installation_id=installation_id, target=target)
        client = self._client()
        owns_client = self._http is None
        try:
            resp = client.post(
                f"{self.config.api_base_url}{path}",
                json=body,
                headers=self._github_headers(app_jwt),
            )
            if resp.status_code not in (200, 201):
                raise GitHubServiceError("installation_token_failed", "Could not mint installation token.", 502)
            data = resp.json()
            token = data.get("token")
            if not isinstance(token, str) or not token:
                raise GitHubServiceError("installation_token_failed", "GitHub returned no installation token.", 502)
            returned_perms = data.get("permissions")
            if isinstance(returned_perms, Mapping):
                for key, level in returned_perms.items():
                    if level != "read" or key not in MINIMUM_READ_ONLY_PERMISSIONS:
                        raise GitHubServiceError(
                            "excessive_permissions",
                            "Minted installation token granted unexpected permissions.",
                            502,
                        )
            return token
        finally:
            if owns_client:
                client.close()

    # --- Verified idempotent webhooks ---

    def process_webhook(
        self,
        *,
        raw_body: bytes,
        signature_header: str,
        event_type: str,
        delivery_id: str,
    ) -> dict[str, Any]:
        if not self.config.is_webhook_configured:
            raise GitHubServiceError("github_webhook_not_configured", "GitHub webhook secret is not configured.", 503)
        assert self.config.webhook_secret is not None
        if not verify_github_webhook_signature(
            raw_body=raw_body,
            signature_header=signature_header,
            webhook_secret=self.config.webhook_secret,
        ):
            raise GitHubServiceError("invalid_signature", "Invalid webhook signature.", 401)
        if not delivery_id or len(delivery_id) > 128:
            raise GitHubServiceError("invalid_input", "Missing X-GitHub-Delivery header.", 400)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise GitHubServiceError("invalid_json", "Webhook payload must be valid JSON.", 400) from None

        with self._db_factory() as conn:
            inserted = conn.execute(
                """INSERT INTO mcp.webhook_events (provider, event_id, event_type, outcome)
                   VALUES ('github', %s, %s, 'processed')
                   ON CONFLICT (provider, event_id) DO NOTHING
                RETURNING event_id""",
                (delivery_id, event_type[:64]),
            ).fetchone()
            if inserted is None:
                return {"accepted": True, "duplicate": True, "event_type": event_type}

            action = str(payload.get("action") or "")
            inst = payload.get("installation") or {}
            inst_id = int(inst["id"]) if isinstance(inst, Mapping) and inst.get("id") is not None else None

            if event_type == "installation" and inst_id is not None:
                if action in ("deleted", "revoked"):
                    conn.execute(
                        """UPDATE mcp.github_installations
                              SET status = 'revoked', revoked_at = now()
                            WHERE installation_id = %s""",
                        (inst_id,),
                    )
                    conn.execute(
                        """UPDATE mcp.github_repo_grants
                              SET revoked_at = now()
                            WHERE installation_id = %s AND revoked_at IS NULL""",
                        (inst_id,),
                    )
                elif action == "suspend":
                    conn.execute(
                        """UPDATE mcp.github_installations
                              SET status = 'suspended'
                            WHERE installation_id = %s AND status = 'active'""",
                        (inst_id,),
                    )
                elif action == "unsuspend":
                    conn.execute(
                        """UPDATE mcp.github_installations
                              SET status = 'active', last_verified_at = now()
                            WHERE installation_id = %s AND status = 'suspended' AND revoked_at IS NULL""",
                        (inst_id,),
                    )

            elif event_type == "installation_repositories" and inst_id is not None:
                if action == "removed":
                    for repo in payload.get("repositories_removed") or []:
                        full_name = str(repo.get("full_name") or "")
                        if "/" in full_name:
                            owner, repo_name = full_name.split("/", 1)
                            conn.execute(
                                """UPDATE mcp.github_repo_grants
                                      SET revoked_at = now()
                                    WHERE installation_id = %s
                                      AND lower(owner) = lower(%s)
                                      AND lower(repo) = lower(%s)""",
                                (inst_id, owner, repo_name),
                            )

            elif event_type == "repository":
                repo = payload.get("repository") or {}
                full_name = str(repo.get("full_name") or "")
                if "/" in full_name and action in ("deleted", "transferred", "renamed"):
                    owner, repo_name = full_name.split("/", 1)
                    conn.execute(
                        """UPDATE mcp.github_repo_grants
                              SET revoked_at = now()
                            WHERE lower(owner) = lower(%s)
                              AND lower(repo) = lower(%s)""",
                        (owner, repo_name),
                    )

            elif event_type == "github_app_authorization" and action == "revoked":
                sender = payload.get("sender") or {}
                gh_user_id = int(sender["id"]) if isinstance(sender, Mapping) and sender.get("id") is not None else None
                if gh_user_id is not None:
                    affected = conn.execute(
                        """DELETE FROM mcp.github_user_tokens
                            WHERE github_user_id = %s
                        RETURNING account_id""",
                        (gh_user_id,),
                    ).fetchall()
                    for a in affected:
                        conn.execute(
                            """UPDATE mcp.github_installations
                                  SET status = 'revoked', revoked_at = now()
                                WHERE account_id = %s""",
                            (a["account_id"],),
                        )
                        conn.execute(
                            """UPDATE mcp.github_repo_grants
                                  SET revoked_at = now()
                                WHERE account_id = %s AND revoked_at IS NULL""",
                            (a["account_id"],),
                        )

        return {"accepted": True, "duplicate": False, "event_type": event_type, "action": action}
