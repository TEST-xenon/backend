"""What the signer is willing to sign. A grant is made by the build service, only for a release that passed
its checks, and allows exactly one `release.json` for that version and one signed checksum list. Everything
else is refused, whoever asks.

The messages are the exact bytes the scanner's release tool asks to have signed:
- a release document:   b"encrypp app release v1\\n" + JSON payload
- a checksum list:      the SSH signature format's signed data (magic "SSHSIG", namespace, hash)"""

from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

RELEASE_CONTEXT = b"encrypp app release v1\n"
SSH_MAGIC = b"SSHSIG"
RELEASE_NAMESPACE = b"encrypp-release"
SSH_HASH_ALGORITHM = b"sha512"
SHA512_BYTES = 64
RELEASE_FORMAT = 1
EXPECTED_ASSETS = 6                    # windows, linux, darwin x amd64, arm64
MAX_VALID_DAYS = 100                   # the scanner's default is 90
ASSET_NAME_RE = re.compile(r"^encrypp_(windows|linux|darwin)_(amd64|arm64)\.(zip|tar\.gz)$")
VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
KINDS = ("release_json", "sums")


class Refused(Exception):
    """The message is not something this grant allows. The reason is safe to show."""


@dataclass
class Grant:
    version: str
    expires: datetime
    left: dict[str, int] = field(default_factory=lambda: {"release_json": 1, "sums": 1})


def _ssh_strings(data: bytes) -> list[bytes]:
    out, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            raise Refused("malformed signing request")
        (n,) = struct.unpack(">I", data[i:i + 4])
        i += 4
        if i + n > len(data):
            raise Refused("malformed signing request")
        out.append(data[i:i + n])
        i += n
    return out


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str):
        raise Refused("release document has a bad time")
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Refused("release document has a bad time") from exc
    if t.tzinfo is None:
        raise Refused("release document has a bad time")
    return t


def classify(message: bytes, grant: Grant, now: datetime) -> str:
    """Return "release_json" or "sums" when the grant allows signing this message, else raise Refused."""
    if message.startswith(SSH_MAGIC):
        parts = _ssh_strings(message[len(SSH_MAGIC):])
        if len(parts) != 4 or parts[0] != RELEASE_NAMESPACE or parts[1] != b"" or parts[2] != SSH_HASH_ALGORITHM \
                or len(parts[3]) != SHA512_BYTES:
            raise Refused("not a release checksum signature")
        return "sums"
    if message.startswith(RELEASE_CONTEXT):
        try:
            doc = json.loads(message[len(RELEASE_CONTEXT):])
        except ValueError as exc:
            raise Refused("release document is not JSON") from exc
        if not isinstance(doc, dict) or doc.get("format") != RELEASE_FORMAT:
            raise Refused("release document has the wrong format")
        if doc.get("version") != grant.version:
            raise Refused("release document is for another version")
        issued, expires = _parse_time(doc.get("issued_at")), _parse_time(doc.get("expires_at"))
        if not (now - timedelta(minutes=10) <= issued <= now + timedelta(minutes=10)):
            raise Refused("release document was not issued now")
        if not (issued < expires <= now + timedelta(days=MAX_VALID_DAYS)):
            raise Refused("release document stays valid too long")
        assets = doc.get("assets")
        if not isinstance(assets, list) or len(assets) != EXPECTED_ASSETS or not all(
                isinstance(a, dict) and isinstance(a.get("name"), str) and ASSET_NAME_RE.match(a["name"]) for a in assets):
            raise Refused("release document does not list the six expected downloads")
        return "release_json"
    raise Refused("this kind of message is not signed by this service")


def authorize(message: bytes, grant: Grant, now: datetime) -> str:
    if now >= grant.expires:
        raise Refused("the grant has expired")
    kind = classify(message, grant, now)
    if grant.left.get(kind, 0) < 1:
        raise Refused(f"the grant already signed its {kind.replace('_', '.')}")
    return kind


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
