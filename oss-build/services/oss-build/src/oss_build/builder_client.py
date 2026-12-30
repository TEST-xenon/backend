"""Asks the builder (a sandbox with no secrets) to run the checks, build and verification for one checkout."""

from __future__ import annotations

import httpx

RUN_TIMEOUT_SECONDS = 3600.0       # a little longer than the builder's own limit
KINDS = ("passed", "failed", "error")


class BuilderBusy(RuntimeError):
    pass


class BuilderClient:
    def __init__(self, url: str, client: httpx.Client | None = None) -> None:
        self._url = url.rstrip("/")
        self._http = client or httpx.Client(timeout=RUN_TIMEOUT_SECONDS)

    def dry_run(self, checkout: str, version: str, summary: str) -> dict:
        """The builder's answer: {kind, reason, steps, tail}. Raises on transport trouble or an unexpected answer."""
        reply = self._http.post(f"{self._url}/run", json={"checkout": checkout, "version": version, "summary": summary})
        if reply.status_code == 409:
            raise BuilderBusy("the builder is busy")
        reply.raise_for_status()
        data = reply.json()
        if data.get("kind") not in KINDS:
            raise ValueError("unexpected builder answer")
        return data
