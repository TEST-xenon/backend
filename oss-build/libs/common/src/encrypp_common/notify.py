"""Client for the notifier service. A failed notification is logged and never stops the caller."""

from __future__ import annotations

import logging
import time

import httpx

from .config import env

log = logging.getLogger("notify")
NOTIFY_TIMEOUT_SECONDS = 5.0
CHANNELS = ("releases", "alerts")


class Notifier:
    def __init__(self, url: str | None = None, client: httpx.Client | None = None) -> None:
        self._url = url or env("NOTIFIER_URL", "http://notifier:8080")
        self._client = client or httpx.Client(timeout=NOTIFY_TIMEOUT_SECONDS)

    def send(self, channel: str, message: str) -> bool:
        if channel not in CHANNELS:
            raise ValueError("unknown channel")
        try:
            reply = self._client.post(f"{self._url}/notify", json={"channel": channel, "message": message})
            return reply.status_code == 200
        except httpx.HTTPError:
            log.warning("notifier unreachable")
            return False


class Throttle:
    """Allow at most one event per `seconds`; counts what was held back so the next message can say so."""

    def __init__(self, seconds: float, clock=time.monotonic) -> None:
        self._seconds, self._clock = seconds, clock
        self._last: float | None = None
        self.held = 0

    def allow(self) -> bool:
        now = self._clock()
        if self._last is None or now - self._last >= self._seconds:
            self._last = now
            return True
        self.held += 1
        return False

    def take_held(self) -> int:
        n, self.held = self.held, 0
        return n
