"""The signed knowledge data the dry run needs next to the build, copied from the live site.

The scanner's release tool builds on top of "what is live now" (the data files stay as they are). A dry run
therefore needs release.json and the signed data from the live address. Everything here is public. A real
deploy later uses its own, fully adopted copy; this one is never deployed."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

import httpx

FETCH_TIMEOUT_SECONDS = 30.0
MAX_FILE_BYTES = 64 * 1024 * 1024
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


def _get(client: httpx.Client, url: str) -> bytes:
    reply = client.get(url)
    reply.raise_for_status()
    if len(reply.content) > MAX_FILE_BYTES:
        raise ValueError("a live file is unexpectedly large")
    return reply.content


def seed_site(base_url: str, site_dir: Path, client: httpx.Client | None = None) -> None:
    """Fill `site_dir` with release.json, data/manifest.json and the data bundle it names. Raises on any trouble."""
    http = client or httpx.Client(timeout=FETCH_TIMEOUT_SECONDS)
    base = base_url.rstrip("/")
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "release.json").write_bytes(_get(http, f"{base}/release.json"))
    data = site_dir / "data"
    data.mkdir(exist_ok=True)
    manifest_raw = _get(http, f"{base}/data/manifest.json")
    (data / "manifest.json").write_bytes(manifest_raw)
    payload = json.loads(base64.b64decode(json.loads(manifest_raw)["payload"]))
    name = payload["bundle"]["name"]
    if not NAME_RE.match(name):
        raise ValueError("the data manifest names an unexpected file")
    (data / name).write_bytes(_get(http, f"{base}/data/{name}"))
