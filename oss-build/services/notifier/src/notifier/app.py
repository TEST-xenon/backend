"""Notifier: the only service that holds the Discord webhook addresses.

POST /notify {"channel": "releases"|"alerts", "message": "..."}  (internal network only)
A channel whose webhook secret is empty is "not set": the message is logged and dropped.
"""

from __future__ import annotations

import logging
from typing import Literal

import httpx
from fastapi import FastAPI
from pydantic import BaseModel, Field

from encrypp_common import config, logs

MAX_MESSAGE_CHARS = 1900          # Discord's limit is 2000; 1900 leaves room for safety
SEND_TIMEOUT_SECONDS = 8.0
log = logging.getLogger("notifier")


class Note(BaseModel):
    channel: Literal["releases", "alerts"]
    message: str = Field(min_length=1, max_length=4000)


def clean(text: str) -> str:
    """One line per row, no control characters, capped."""
    kept = "".join(c for c in text if c == "\n" or c.isprintable())
    return kept[:MAX_MESSAGE_CHARS]


def create_app(client: httpx.Client | None = None) -> FastAPI:
    app = FastAPI(title="notifier", docs_url=None, redoc_url=None)
    http = client or httpx.Client(timeout=SEND_TIMEOUT_SECONDS)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/notify")
    def notify(note: Note) -> dict[str, str]:
        hook = config.read_secret(f"discord_{note.channel}_webhook", required=False)
        if not hook:
            log.info("channel %s not set up; message dropped", note.channel)
            return {"status": "not-set-up"}
        body = {"content": clean(note.message), "allowed_mentions": {"parse": []}}   # no @everyone, no pings
        try:
            reply = http.post(hook, json=body)
        except httpx.HTTPError:
            log.warning("discord unreachable for %s", note.channel)
            return {"status": "failed"}
        if reply.status_code < 300:
            message_id = None
            if reply.status_code == 200:
                try:
                    value = reply.json().get("id")
                    if isinstance(value, str) and value.isdigit():
                        message_id = value
                except (ValueError, AttributeError):
                    pass
            if message_id:
                log.info("discord delivered to %s: HTTP %d, message_id %s", note.channel, reply.status_code, message_id)
            else:
                log.info("discord delivered to %s: HTTP %d", note.channel, reply.status_code)
            return {"status": "sent"}
        log.warning("discord rejected %s: HTTP %d", note.channel, reply.status_code)
        return {"status": "failed"}

    return app


def main() -> FastAPI:          # uvicorn --factory notifier.app:main
    logs.setup("notifier")
    # Never log full Discord webhook URLs/tokens via httpx INFO logs.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return create_app()
