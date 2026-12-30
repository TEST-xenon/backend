"""Gateway app. Routes today: GET /healthz and POST /webhooks/github."""

from __future__ import annotations

from fastapi import FastAPI

from encrypp_common import config, db, logs
from encrypp_common.notify import Notifier

from .store import PgStore
from .webhook import make_router


def create_app(secret: bytes, store, notifier: Notifier, **kw) -> FastAPI:
    app = FastAPI(title="gateway", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(make_router(secret, store, notifier, **kw))
    return app


def main() -> FastAPI:          # uvicorn --factory gateway.app:main
    logs.setup("gateway")
    secret = config.read_secret("github_webhook_secret").encode()
    store = PgStore(lambda: db.connect("gateway_app", "db_gateway_password"))
    return create_app(secret, store, Notifier())
