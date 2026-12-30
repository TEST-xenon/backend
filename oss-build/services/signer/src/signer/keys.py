"""Loads the primary signing key from its secret file: PKCS#8 PEM, or the 32-byte seed as 64 hex characters
(the two forms the scanner's own key files use)."""

from __future__ import annotations

import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SEED_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class KeyError_(ValueError):
    """The key file is not an Ed25519 key. The message never contains key material."""


def load_private_key(text: str) -> Ed25519PrivateKey:
    text = text.strip()
    if SEED_HEX_RE.match(text):
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))
    try:
        key = serialization.load_pem_private_key(text.encode(), password=None)
    except (ValueError, TypeError) as exc:
        raise KeyError_("the signing key file is neither PKCS#8 PEM nor a 64-character hex seed") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyError_("the signing key is not an Ed25519 key")
    return key


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
