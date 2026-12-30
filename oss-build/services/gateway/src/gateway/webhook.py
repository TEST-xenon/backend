"""GitHub webhook: a doorbell only.

A valid message does nothing but queue "a release may be requested". The build service then asks GitHub itself
whether the tag is real, annotated, on main and newer than the live version, so a forged or odd message cannot
make the server build anything GitHub does not confirm.

Order of checks (cheap and safe first): rate limit, size cap, signature (constant time, before the body is parsed),
event type, strict tag name, replay (delivery id), duplicate tag.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import time
from collections import deque
from typing import Protocol

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from encrypp_common.notify import Notifier, Throttle

MAX_BODY_BYTES = 256 * 1024                 # GitHub push payloads are far smaller in practice; this is a cap, not a target
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60.0
ALERT_EVERY_SECONDS = 60.0
SHA_HEX_LENGTH = 40
TAG_RE = re.compile(r"^v\d{1,4}\.\d{1,4}\.\d{1,4}$")
REF_PREFIX = "refs/tags/"
DELIVERY_RE = re.compile(r"^[0-9A-Fa-f-]{36}$")
SHA_RE = re.compile(rf"^[0-9a-f]{{{SHA_HEX_LENGTH}}}$")
log = logging.getLogger("gateway")


class Store(Protocol):
    def record_delivery(self, delivery_id: str, event: str) -> bool: ...   # False if seen before
    def add_request(self, tag: str, sha: str) -> bool: ...                 # False if the tag is already known


class SlidingWindow:
    def __init__(self, limit: int, window: float, clock=time.monotonic) -> None:
        self._limit, self._window, self._clock = limit, window, clock
        self._hits: deque[float] = deque()

    def allow(self) -> bool:
        now = self._clock()
        while self._hits and now - self._hits[0] >= self._window:
            self._hits.popleft()
        if len(self._hits) >= self._limit:
            return False
        self._hits.append(now)
        return True


def signature_ok(secret: bytes, body: bytes, header: str | None) -> bool:
    if not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), header.encode("ascii", "ignore"))


def make_router(secret: bytes, store: Store, notifier: Notifier, *, limiter: SlidingWindow | None = None,
                throttle: Throttle | None = None) -> APIRouter:
    router = APIRouter()
    limiter = limiter or SlidingWindow(RATE_LIMIT_REQUESTS, RATE_LIMIT_WINDOW_SECONDS)
    throttle = throttle or Throttle(ALERT_EVERY_SECONDS)

    def reject(status: int, reason: str) -> JSONResponse:
        """Alert (at most once a minute, no message content, no secrets) and answer with a bare status."""
        log.warning("webhook rejected: %s", reason)
        if throttle.allow():
            held = throttle.take_held()
            extra = f" (+{held} more in the last minute)" if held else ""
            notifier.send("alerts", f"Webhook rejected: {reason}{extra}")
        return JSONResponse({"status": "rejected"}, status_code=status)

    async def read_capped(request: Request) -> bytes | None:
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            return None
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                return None
        return bytes(body)

    @router.post("/webhooks/github")
    async def github(request: Request) -> JSONResponse:
        if not limiter.allow():
            return reject(429, "rate limit")
        body = await read_capped(request)
        if body is None:
            return reject(413, "body too large")
        if not signature_ok(secret, body, request.headers.get("x-hub-signature-256")):
            return reject(401, "bad signature")

        event = request.headers.get("x-github-event", "")
        delivery = request.headers.get("x-github-delivery", "")
        if not DELIVERY_RE.match(delivery):
            return reject(400, "bad delivery id")
        if event == "ping":
            return JSONResponse({"status": "pong"})
        if event != "push":
            return JSONResponse({"status": "ignored"})
        try:
            data = json.loads(body)
        except ValueError:
            return reject(400, "bad json")
        if not isinstance(data, dict):
            return reject(400, "bad json")
        if not store.record_delivery(delivery, event):
            return JSONResponse({"status": "duplicate"})

        ref, sha = data.get("ref"), data.get("after")
        if not (isinstance(ref, str) and ref.startswith(REF_PREFIX) and TAG_RE.match(ref[len(REF_PREFIX):])):
            return JSONResponse({"status": "ignored"})          # branch pushes and other tags: not our business
        if data.get("deleted") is True or not (isinstance(sha, str) and SHA_RE.match(sha)):
            return JSONResponse({"status": "ignored"})
        added = store.add_request(ref[len(REF_PREFIX):], sha)
        return JSONResponse({"status": "queued" if added else "known"}, status_code=202 if added else 200)

    return router
