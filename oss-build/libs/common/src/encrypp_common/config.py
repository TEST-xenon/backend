"""Settings come from environment variables; secrets come from files, never from the environment itself."""

from __future__ import annotations

import os
from pathlib import Path

from encrypp_common.errors import ConfigError

SECRETS_DIR = Path("/run/secrets")


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value == "":
        raise ConfigError(f"missing setting {name}")
    return value


def secret_path(name: str) -> Path:
    """`<NAME>_FILE` in the environment wins; otherwise /run/secrets/<name>."""
    override = os.environ.get(f"{name.upper()}_FILE")
    return Path(override) if override else SECRETS_DIR / name


def read_secret(name: str, *, required: bool = True) -> str:
    """The text of one secret file, trimmed. An empty file counts as "not set"."""
    path = secret_path(name)
    try:
        text = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        text = ""
    if not text and required:
        raise ConfigError(f"secret {name} is not set")
    return text
