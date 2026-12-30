"""Audit-safe structured JSON logging helpers with secret/token redaction."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import re
from typing import Any

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_PAT]"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\bwhsec_[A-Za-z0-9]{16,}\b"), "[REDACTED_WEBHOOK_SECRET]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
)

_SENSITIVE_FIELDS = frozenset(
    {
        "authorization",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "secret",
        "password",
        "private_key",
        "webhook_secret",
        "cookie",
        "set-cookie",
        "prompt",
        "source_code",
    }
)


def redact_secrets(text: str) -> str:
    """Remove known credential and bearer token patterns from log text."""
    if not isinstance(text, str) or not text:
        return ""
    result = text
    for pattern, replacement in _REDACTION_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def sanitize_log_fields(fields: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in fields.items():
        if key.lower() in _SENSITIVE_FIELDS:
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, str):
            cleaned[key] = redact_secrets(value)[:500]
        elif isinstance(value, (int, float, bool)) or value is None:
            cleaned[key] = value
        else:
            cleaned[key] = redact_secrets(str(value))[:500]
    return cleaned


class AuditJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON with secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact_secrets(record.getMessage())[:1000],
        }
        extra = getattr(record, "audit_fields", None)
        if isinstance(extra, dict):
            payload.update(sanitize_log_fields(extra))
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def get_audit_logger(name: str = "encrypp.mcp") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(AuditJsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger
