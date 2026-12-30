"""Release tags are `vX.Y.Z`; nothing else is a release."""

from __future__ import annotations

import re

import httpx

TAG_RE = re.compile(r"^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
VERSION_RE = re.compile(r"^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
LIVE_TIMEOUT_SECONDS = 10.0


def parse_tag(tag: str) -> tuple[int, int, int] | None:
    m = TAG_RE.match(tag)
    return tuple(int(x) for x in m.groups()) if m else None


def fetch_live(url: str, client: httpx.Client | None = None) -> tuple[int, int, int]:
    """The version the public site serves right now. Raises on anything unexpected (callers fail closed)."""
    http = client or httpx.Client(timeout=LIVE_TIMEOUT_SECONDS)
    reply = http.get(url)
    reply.raise_for_status()
    m = VERSION_RE.match(reply.text.strip())
    if not m:
        raise ValueError("the live version file is not X.Y.Z")
    return tuple(int(x) for x in m.groups())
