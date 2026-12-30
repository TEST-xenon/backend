"""Centralized typed error registry for the standalone Encrypp MCP services.

Shared across `api`, `fetcher`, and `analyzer` with zero external dependencies.
Dockerfiles copy this module directly into `/app/mcp_errors.py`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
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

_SENSITIVE_KEYS = frozenset(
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


def _redact_text(text: str) -> str:
    result = text
    for pattern, replacement in _REDACTION_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def _sanitize_context(context: dict[str, Any] | None) -> dict[str, Any]:
    if not context:
        return {}
    cleaned: dict[str, Any] = {}
    for key, value in context.items():
        if key.lower() in _SENSITIVE_KEYS:
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, str):
            cleaned[key] = _redact_text(value)[:500]
        elif isinstance(value, (int, float, bool)) or value is None:
            cleaned[key] = value
        else:
            cleaned[key] = _redact_text(str(value))[:500]
    return cleaned


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class ErrorCode(str, Enum):
    # Auth & OAuth domain
    UNAUTHORIZED = "unauthorized"
    INVALID_TOKEN = "invalid_token"
    INSUFFICIENT_SCOPE = "insufficient_scope"
    DESKTOP_CLIENT_REQUIRED = "desktop_client_required"
    REVALIDATION_REQUIRED = "revalidation_required"

    # Validation & resource domain
    INVALID_INPUT = "invalid_input"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    RATE_LIMITED = "rate_limited"
    NOT_AVAILABLE = "not_available"

    # GitHub fetch domain
    GITHUB_FETCH_DISABLED = "github_fetch_disabled"
    GITHUB_ACCESS_REVOKED = "github_access_revoked"
    REPOSITORY_NOT_AUTHORIZED = "repository_not_authorized"
    SSRF_BLOCKED = "ssrf_blocked"
    FETCH_FAILED = "fetch_failed"
    FETCH_LIMIT_EXCEEDED = "fetch_limit_exceeded"

    # Analyzer & scan domain
    SCAN_FAILED = "scan_failed"
    SCAN_TIMEOUT = "scan_timeout"
    SCAN_BUSY = "scan_busy"
    ISOLATION_VIOLATION = "isolation_violation"

    # Billing / entitlement domain
    QUOTA_EXCEEDED = "quota_exceeded"
    BILLING_DISABLED = "billing_disabled"

    # Configuration & internal domain
    CONFIG_INVALID = "config_invalid"
    UPSTREAM_UNAVAILABLE = "upstream_unavailable"
    INTERNAL_ERROR = "internal_error"


@dataclass(frozen=True)
class ErrorDefinition:
    code: ErrorCode
    domain: str
    http_status: int
    severity: Severity
    retryable: bool
    public_message: str


ERROR_REGISTRY: dict[ErrorCode, ErrorDefinition] = {
    ErrorCode.UNAUTHORIZED: ErrorDefinition(
        ErrorCode.UNAUTHORIZED, "auth", 401, Severity.WARNING, False,
        "Authentication is required.",
    ),
    ErrorCode.INVALID_TOKEN: ErrorDefinition(
        ErrorCode.INVALID_TOKEN, "auth", 401, Severity.WARNING, False,
        "The provided credential is invalid or expired.",
    ),
    ErrorCode.INSUFFICIENT_SCOPE: ErrorDefinition(
        ErrorCode.INSUFFICIENT_SCOPE, "auth", 403, Severity.WARNING, False,
        "Insufficient permission for this operation.",
    ),
    ErrorCode.DESKTOP_CLIENT_REQUIRED: ErrorDefinition(
        ErrorCode.DESKTOP_CLIENT_REQUIRED, "auth", 403, Severity.WARNING, False,
        "This tool is available only to authorized desktop clients.",
    ),
    ErrorCode.REVALIDATION_REQUIRED: ErrorDefinition(
        ErrorCode.REVALIDATION_REQUIRED, "auth", 403, Severity.WARNING, False,
        "Repository authorization must be revalidated.",
    ),
    ErrorCode.INVALID_INPUT: ErrorDefinition(
        ErrorCode.INVALID_INPUT, "validation", 400, Severity.WARNING, False,
        "The request input is invalid.",
    ),
    ErrorCode.NOT_FOUND: ErrorDefinition(
        ErrorCode.NOT_FOUND, "resource", 404, Severity.INFO, False,
        "The requested resource was not found.",
    ),
    ErrorCode.CONFLICT: ErrorDefinition(
        ErrorCode.CONFLICT, "resource", 409, Severity.WARNING, False,
        "The request conflicts with the current state.",
    ),
    ErrorCode.RATE_LIMITED: ErrorDefinition(
        ErrorCode.RATE_LIMITED, "resource", 429, Severity.WARNING, True,
        "Rate limit exceeded. Please retry later.",
    ),
    ErrorCode.NOT_AVAILABLE: ErrorDefinition(
        ErrorCode.NOT_AVAILABLE, "resource", 501, Severity.INFO, False,
        "This feature is not currently enabled.",
    ),
    ErrorCode.GITHUB_FETCH_DISABLED: ErrorDefinition(
        ErrorCode.GITHUB_FETCH_DISABLED, "github", 403, Severity.INFO, False,
        "Hosted GitHub repository fetching is disabled.",
    ),
    ErrorCode.GITHUB_ACCESS_REVOKED: ErrorDefinition(
        ErrorCode.GITHUB_ACCESS_REVOKED, "github", 403, Severity.WARNING, False,
        "GitHub access to this repository has been revoked.",
    ),
    ErrorCode.REPOSITORY_NOT_AUTHORIZED: ErrorDefinition(
        ErrorCode.REPOSITORY_NOT_AUTHORIZED, "github", 403, Severity.WARNING, False,
        "This repository is not authorized for scanning.",
    ),
    ErrorCode.SSRF_BLOCKED: ErrorDefinition(
        ErrorCode.SSRF_BLOCKED, "fetch", 403, Severity.WARNING, False,
        "The target address is not allowed.",
    ),
    ErrorCode.FETCH_FAILED: ErrorDefinition(
        ErrorCode.FETCH_FAILED, "fetch", 502, Severity.ERROR, True,
        "Failed to fetch the target repository.",
    ),
    ErrorCode.FETCH_LIMIT_EXCEEDED: ErrorDefinition(
        ErrorCode.FETCH_LIMIT_EXCEEDED, "fetch", 413, Severity.WARNING, False,
        "The target repository exceeds allowed size or file limits.",
    ),
    ErrorCode.SCAN_FAILED: ErrorDefinition(
        ErrorCode.SCAN_FAILED, "analyzer", 500, Severity.ERROR, False,
        "The scan failed to complete.",
    ),
    ErrorCode.SCAN_TIMEOUT: ErrorDefinition(
        ErrorCode.SCAN_TIMEOUT, "analyzer", 504, Severity.WARNING, True,
        "The scan timed out.",
    ),
    ErrorCode.SCAN_BUSY: ErrorDefinition(
        ErrorCode.SCAN_BUSY, "analyzer", 503, Severity.WARNING, True,
        "The analyzer is busy. Please retry shortly.",
    ),
    ErrorCode.ISOLATION_VIOLATION: ErrorDefinition(
        ErrorCode.ISOLATION_VIOLATION, "analyzer", 400, Severity.CRITICAL, False,
        "The scan request violated sandbox isolation rules.",
    ),
    ErrorCode.QUOTA_EXCEEDED: ErrorDefinition(
        ErrorCode.QUOTA_EXCEEDED, "billing", 429, Severity.WARNING, False,
        "The account scan quota has been exceeded.",
    ),
    ErrorCode.BILLING_DISABLED: ErrorDefinition(
        ErrorCode.BILLING_DISABLED, "billing", 501, Severity.INFO, False,
        "Billing is not enabled on this deployment.",
    ),
    ErrorCode.CONFIG_INVALID: ErrorDefinition(
        ErrorCode.CONFIG_INVALID, "config", 500, Severity.CRITICAL, False,
        "Service configuration is invalid.",
    ),
    ErrorCode.UPSTREAM_UNAVAILABLE: ErrorDefinition(
        ErrorCode.UPSTREAM_UNAVAILABLE, "internal", 503, Severity.ERROR, True,
        "A dependent service is temporarily unavailable.",
    ),
    ErrorCode.INTERNAL_ERROR: ErrorDefinition(
        ErrorCode.INTERNAL_ERROR, "internal", 500, Severity.CRITICAL, False,
        "An unexpected internal error occurred.",
    ),
}


@dataclass(frozen=True)
class McpErrorResponse:
    code: str
    domain: str
    message: str
    severity: str
    retryable: bool
    request_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "error": {
                "code": self.code,
                "domain": self.domain,
                "message": self.message,
                "severity": self.severity,
                "retryable": self.retryable,
            }
        }
        if self.request_id:
            payload["error"]["request_id"] = self.request_id
        return payload


class McpError(Exception):
    """Base typed exception for MCP services. Preserves cause and hides internal diagnostics."""

    default_code: ErrorCode = ErrorCode.INTERNAL_ERROR

    def __init__(
        self,
        internal_message: str | None = None,
        *,
        code: ErrorCode | None = None,
        public_message: str | None = None,
        http_status: int | None = None,
        severity: Severity | None = None,
        retryable: bool | None = None,
        context: dict[str, Any] | None = None,
        cause: BaseException | None = None,
    ) -> None:
        resolved_code = code or self.default_code
        defn = ERROR_REGISTRY[resolved_code]
        self.code = resolved_code
        self.domain = defn.domain
        self.http_status = defn.http_status if http_status is None else http_status
        self.severity = defn.severity if severity is None else severity
        self.retryable = defn.retryable if retryable is None else retryable
        self.public_message = defn.public_message if public_message is None else public_message
        self.internal_message = internal_message or self.public_message
        self.context = _sanitize_context(context)
        if cause is not None:
            self.__cause__ = cause
        super().__init__(self.internal_message)

    def to_response(self, *, request_id: str | None = None) -> McpErrorResponse:
        return McpErrorResponse(
            code=self.code.value,
            domain=self.domain,
            message=self.public_message,
            severity=self.severity.value,
            retryable=self.retryable,
            request_id=request_id,
        )

    def to_public_dict(self, *, request_id: str | None = None) -> dict[str, Any]:
        return self.to_response(request_id=request_id).to_dict()

    def to_log_dict(self, *, request_id: str | None = None) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "code": self.code.value,
            "domain": self.domain,
            "severity": self.severity.value,
            "retryable": self.retryable,
            "internal_message": _redact_text(self.internal_message)[:1000],
            "context": self.context,
        }
        if request_id:
            entry["request_id"] = request_id
        if self.__cause__ is not None:
            entry["cause_type"] = type(self.__cause__).__name__
            entry["cause_message"] = _redact_text(str(self.__cause__))[:500]
        return entry


class AuthError(McpError):
    default_code = ErrorCode.UNAUTHORIZED


class ValidationError(McpError):
    default_code = ErrorCode.INVALID_INPUT


class NotFoundError(McpError):
    default_code = ErrorCode.NOT_FOUND


class FetchError(McpError):
    default_code = ErrorCode.FETCH_FAILED


class AnalyzerError(McpError):
    default_code = ErrorCode.SCAN_FAILED


class IsolationError(McpError):
    default_code = ErrorCode.ISOLATION_VIOLATION


class ConfigError(McpError):
    default_code = ErrorCode.CONFIG_INVALID


def wrap_error(
    exc: BaseException,
    code: ErrorCode = ErrorCode.INTERNAL_ERROR,
    *,
    internal_message: str | None = None,
    context: dict[str, Any] | None = None,
) -> McpError:
    if isinstance(exc, McpError):
        return exc
    return McpError(
        internal_message or str(exc) or type(exc).__name__,
        code=code,
        context=context,
        cause=exc,
    )
