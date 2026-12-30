"""Signer (internal network only).

  GET  /v1/pubkey                public key, hex (the scanner's release tool asks for it)
  POST /v1/grants   (admin)      the build service opens a grant for one verified release
  POST /v1/grants/revoke (admin) and closes it when the release is over
  POST /v1/sign     (grant)      signs one allowed message; every signature sends an alert first
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from datetime import timedelta
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from encrypp_common import config, logs
from encrypp_common.notify import Notifier

from .keys import load_private_key, public_hex
from .policy import VERSION_RE, Grant, Refused, authorize, utcnow

GRANT_LIFETIME = timedelta(hours=2)
MAX_MESSAGE_BYTES = 64 * 1024
MAX_OPEN_GRANTS = 4
log = logging.getLogger("signer")


class GrantRequest(BaseModel):
    version: str = Field(pattern=VERSION_RE.pattern)


class RevokeRequest(BaseModel):
    token: str = Field(min_length=20, max_length=200)


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_app(key: Ed25519PrivateKey, admin_secret: str, notifier: Notifier, now: Callable = utcnow) -> FastAPI:
    app = FastAPI(title="signer", docs_url=None, redoc_url=None, openapi_url=None)
    grants: dict[str, Grant] = {}
    pub = public_hex(key)

    def is_admin(authorization: str | None) -> bool:
        return bool(authorization) and hmac.compare_digest(authorization.encode(), f"Bearer {admin_secret}".encode())

    def drop_expired() -> None:
        for k in [k for k, g in grants.items() if now() >= g.expires]:
            del grants[k]

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/v1/pubkey")
    def pubkey() -> dict[str, str]:
        return {"public": pub}

    @app.post("/v1/grants")
    def open_grant(req: GrantRequest, authorization: str | None = Header(default=None)) -> JSONResponse:
        if not is_admin(authorization):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        drop_expired()
        if len(grants) >= MAX_OPEN_GRANTS:
            return JSONResponse({"error": "too many open grants"}, status_code=429)
        token = secrets.token_urlsafe(32)
        grants[_digest(token)] = Grant(req.version, now() + GRANT_LIFETIME)
        notifier.send("alerts", f"Signing grant opened for release {req.version}.")
        return JSONResponse({"token": token})

    @app.post("/v1/grants/revoke")
    def revoke(req: RevokeRequest, authorization: str | None = Header(default=None)) -> JSONResponse:
        if not is_admin(authorization):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        grants.pop(_digest(req.token), None)
        return JSONResponse({"status": "ok"})

    @app.post("/v1/sign")
    async def sign(request: Request, x_grant: str | None = Header(default=None)) -> JSONResponse:
        grant = grants.get(_digest(x_grant)) if x_grant else None
        if grant is not None and now() >= grant.expires:
            grants.pop(_digest(x_grant), None)
            grant = None
        if grant is None:
            log.warning("sign refused: no valid grant")
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_MESSAGE_BYTES:
            return JSONResponse({"error": "too large"}, status_code=413)
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_MESSAGE_BYTES:
                return JSONResponse({"error": "too large"}, status_code=413)
        try:
            kind = authorize(bytes(body), grant, now())
        except Refused as why:
            log.warning("sign refused: %s", why)
            notifier.send("alerts", f"Signing refused for release {grant.version}: {why}.")
            return JSONResponse({"error": "refused", "reason": str(why)}, status_code=403)
        grant.left[kind] -= 1
        notifier.send("alerts", f"Signing {kind.replace('_', '.')} for release {grant.version}.")   # the alert comes first
        return JSONResponse({"signature": key.sign(bytes(body)).hex()})

    return app


def main() -> FastAPI:          # uvicorn --factory signer.app:main
    logs.setup("signer")
    key = load_private_key(config.read_secret("signing_primary"))
    return create_app(key, config.read_secret("signer_admin_secret"), Notifier())
