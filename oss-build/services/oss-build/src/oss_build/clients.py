"""Clients of the signer and the publisher."""

from __future__ import annotations

import httpx

from .builder_client import BuilderBusy

SIGNER_TIMEOUT_SECONDS = 10.0
PUBLISH_TIMEOUT_SECONDS = 3600.0
KINDS = ("passed", "failed", "error")


class SignerClient:
    """Opens and closes the one-release signing grant. The grant token goes to the publisher, never to a log."""

    def __init__(self, url: str, admin_secret: str, client: httpx.Client | None = None) -> None:
        self._url = url.rstrip("/")
        self._auth = {"Authorization": f"Bearer {admin_secret}"}
        self._http = client or httpx.Client(timeout=SIGNER_TIMEOUT_SECONDS)

    def open_grant(self, version: str) -> str:
        r = self._http.post(f"{self._url}/v1/grants", json={"version": version}, headers=self._auth)
        r.raise_for_status()
        return r.json()["token"]

    def revoke(self, token: str) -> None:
        try:
            self._http.post(f"{self._url}/v1/grants/revoke", json={"token": token}, headers=self._auth)
        except httpx.HTTPError:
            pass                                      # the grant expires by itself after two hours


class PublisherClient:
    def __init__(self, url: str, client: httpx.Client | None = None) -> None:
        self._url = url.rstrip("/")
        self._http = client or httpx.Client(timeout=PUBLISH_TIMEOUT_SECONDS)

    def _post(self, path: str, body: dict) -> dict:
        r = self._http.post(f"{self._url}{path}", json=body)
        if r.status_code == 409:
            raise BuilderBusy("the publisher is busy")
        r.raise_for_status()
        data = r.json()
        if data.get("kind") not in KINDS:
            raise ValueError("unexpected publisher answer")
        return data

    def release(self, checkout: str, version: str, summary: str, grant: str) -> dict:
        return self._post("/release", {"checkout": checkout, "version": version, "summary": summary, "grant": grant})

    def export(self, checkout: str, version: str) -> dict:
        return self._post("/export", {"checkout": checkout, "version": version})
