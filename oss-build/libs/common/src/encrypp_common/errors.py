"""Centralized typed error registry for Encrypp release backend services.

Design goals:
- Zero external dependencies and no circular imports.
- Standardized domain-specific error codes, severities, and retryability.
- Strict separation between safe public messages and internal diagnostic details.
- Original exception causes are always preserved via Python exception chaining (`from exc`).
- Recovery/retry decisions stay in calling services using the `retryable` flag.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_PAT]"),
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
    # Configuration domain
    CONFIG_MISSING = "CONFIG_MISSING"
    CONFIG_INVALID = "CONFIG_INVALID"

    # Validation / request domain
    VALIDATION_FAILED = "VALIDATION_FAILED"
    BAD_REQUEST = "BAD_REQUEST"

    # Auth / authorization domain
    AUTH_UNAUTHORIZED = "AUTH_UNAUTHORIZED"
    AUTH_FORBIDDEN = "AUTH_FORBIDDEN"
    AUTH_SIGNATURE_INVALID = "AUTH_SIGNATURE_INVALID"
    AUTH_REPLAY_DETECTED = "AUTH_REPLAY_DETECTED"

    # Resource / queue domain
    RESOURCE_NOT_FOUND = "RESOURCE_NOT_FOUND"
    RESOURCE_CONFLICT = "RESOURCE_CONFLICT"
    RATE_LIMITED = "RATE_LIMITED"

    # Database domain
    DB_ERROR = "DB_ERROR"
    DB_UNAVAILABLE = "DB_UNAVAILABLE"

    # Release pipeline domains
    BUILD_FAILED = "BUILD_FAILED"
    BUILD_TIMEOUT = "BUILD_TIMEOUT"
    SIGNER_GRANT_INVALID = "SIGNER_GRANT_INVALID"
    SIGNER_REFUSED = "SIGNER_REFUSED"
    SIGNER_UNAVAILABLE = "SIGNER_UNAVAILABLE"
    PUBLISH_FAILED = "PUBLISH_FAILED"
    EXPORT_FAILED = "EXPORT_FAILED"
    NOTIFY_FAILED = "NOTIFY_FAILED"

    # External / internal domain
    EXTERNAL_SERVICE_ERROR = "EXTERNAL_SERVICE_ERROR"
    EXTERNAL_TIMEOUT = "EXTERNAL_TIMEOUT"
    INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclass(frozen=True)
class ErrorDefinition:
    code: ErrorCode
    domain: str
    http_status: int
    severity: Severity
    retryable: bool
    public_message: str


ERROR_REGISTRY: dict[ErrorCode, ErrorDefinition] = {
    ErrorCode.CONFIG_MISSING: ErrorDefinition(
        ErrorCode.CONFIG_MISSING, "config", 500, Severity.CRITICAL, False,
        "Service configuration is incomplete.",
    ),
    ErrorCode.CONFIG_INVALID: ErrorDefinition(
        ErrorCode.CONFIG_INVALID, "config", 500, Severity.CRITICAL, False,
        "Service configuration is invalid.",
    ),
    ErrorCode.VALIDATION_FAILED: ErrorDefinition(
        ErrorCode.VALIDATION_FAILED, "validation", 422, Severity.WARNING, False,
        "The request failed validation.",
    ),
    ErrorCode.BAD_REQUEST: ErrorDefinition(
        ErrorCode.BAD_REQUEST, "validation", 400, Severity.WARNING, False,
        "The request could not be processed.",
    ),
    ErrorCode.AUTH_UNAUTHORIZED: ErrorDefinition(
        ErrorCode.AUTH_UNAUTHORIZED, "auth", 401, Severity.WARNING, False,
        "Authentication is required.",
    ),
    ErrorCode.AUTH_FORBIDDEN: ErrorDefinition(
        ErrorCode.AUTH_FORBIDDEN, "auth", 403, Severity.WARNING, False,
        "Access is denied.",
    ),
    ErrorCode.AUTH_SIGNATURE_INVALID: ErrorDefinition(
        ErrorCode.AUTH_SIGNATURE_INVALID, "auth", 401, Severity.WARNING, False,
        "Invalid request signature.",
    ),
    ErrorCode.AUTH_REPLAY_DETECTED: ErrorDefinition(
        ErrorCode.AUTH_REPLAY_DETECTED, "auth", 409, Severity.INFO, False,
        "Duplicate delivery ignored.",
    ),
    ErrorCode.RESOURCE_NOT_FOUND: ErrorDefinition(
        ErrorCode.RESOURCE_NOT_FOUND, "resource", 404, Severity.INFO, False,
        "The requested resource was not found.",
    ),
    ErrorCode.RESOURCE_CONFLICT: ErrorDefinition(
        ErrorCode.RESOURCE_CONFLICT, "resource", 409, Severity.WARNING, False,
        "The request conflicts with the current state.",
    ),
    ErrorCode.RATE_LIMITED: ErrorDefinition(
        ErrorCode.RATE_LIMITED, "resource", 429, Severity.WARNING, True,
        "Too many requests. Please retry later.",
    ),
    ErrorCode.DB_ERROR: ErrorDefinition(
        ErrorCode.DB_ERROR, "database", 500, Severity.ERROR, False,
        "A database error occurred.",
    ),
    ErrorCode.DB_UNAVAILABLE: ErrorDefinition(
        ErrorCode.DB_UNAVAILABLE, "database", 503, Severity.CRITICAL, True,
        "The database is temporarily unavailable.",
    ),
    ErrorCode.BUILD_FAILED: ErrorDefinition(
        ErrorCode.BUILD_FAILED, "build", 422, Severity.ERROR, False,
        "The release build failed verification.",
    ),
    ErrorCode.BUILD_TIMEOUT: ErrorDefinition(
        ErrorCode.BUILD_TIMEOUT, "build", 504, Severity.ERROR, True,
        "The release build timed out.",
    ),
    ErrorCode.SIGNER_GRANT_INVALID: ErrorDefinition(
        ErrorCode.SIGNER_GRANT_INVALID, "signer", 403, Severity.WARNING, False,
        "No valid signing grant is active for this request.",
    ),
    ErrorCode.SIGNER_REFUSED: ErrorDefinition(
        ErrorCode.SIGNER_REFUSED, "signer", 403, Severity.WARNING, False,
        "The signer refused this signing request.",
    ),
    ErrorCode.SIGNER_UNAVAILABLE: ErrorDefinition(
        ErrorCode.SIGNER_UNAVAILABLE, "signer", 503, Severity.ERROR, True,
        "The signing service is temporarily unavailable.",
    ),
    ErrorCode.PUBLISH_FAILED: ErrorDefinition(
        ErrorCode.PUBLISH_FAILED, "publish", 502, Severity.ERROR, True,
        "Publishing the release failed.",
    ),
    ErrorCode.EXPORT_FAILED: ErrorDefinition(
        ErrorCode.EXPORT_FAILED, "publish", 502, Severity.WARNING, True,
        "Public repository export failed and can be retried.",
    ),
    ErrorCode.NOTIFY_FAILED: ErrorDefinition(
        ErrorCode.NOTIFY_FAILED, "notify", 502, Severity.WARNING, True,
        "Notification delivery failed.",
    ),
    ErrorCode.EXTERNAL_SERVICE_ERROR: ErrorDefinition(
        ErrorCode.EXTERNAL_SERVICE_ERROR, "external", 502, Severity.ERROR, True,
        "An upstream service returned an error.",
    ),
    ErrorCode.EXTERNAL_TIMEOUT: ErrorDefinition(
        ErrorCode.EXTERNAL_TIMEOUT, "external", 504, Severity.WARNING, True,
        "An upstream service timed out.",
    ),
    ErrorCode.INTERNAL_ERROR: ErrorDefinition(
        ErrorCode.INTERNAL_ERROR, "internal", 500, Severity.CRITICAL, False,
        "An unexpected internal error occurred.",
    ),
}


@dataclass(frozen=True)
class ErrorResponse:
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


class AppError(Exception):
    """Base typed exception with safe public message and preserved internal cause."""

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

    def to_response(self, *, request_id: str | None = None) -> ErrorResponse:
        return ErrorResponse(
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


class ConfigError(AppError, RuntimeError):
    """A required setting or secret is missing or invalid. Never includes secret values."""

    default_code = ErrorCode.CONFIG_MISSING


class ValidationError(AppError):
    default_code = ErrorCode.VALIDATION_FAILED


class AuthError(AppError):
    default_code = ErrorCode.AUTH_UNAUTHORIZED


class ForbiddenError(AppError):
    default_code = ErrorCode.AUTH_FORBIDDEN


class NotFoundError(AppError):
    default_code = ErrorCode.RESOURCE_NOT_FOUND


class ConflictError(AppError):
    default_code = ErrorCode.RESOURCE_CONFLICT


class RateLimitError(AppError):
    default_code = ErrorCode.RATE_LIMITED


class DatabaseError(AppError):
    default_code = ErrorCode.DB_ERROR


class BuildError(AppError):
    default_code = ErrorCode.BUILD_FAILED


class SignerError(AppError):
    default_code = ErrorCode.SIGNER_REFUSED


class PublishError(AppError):
    default_code = ErrorCode.PUBLISH_FAILED


class ExternalServiceError(AppError):
    default_code = ErrorCode.EXTERNAL_SERVICE_ERROR


def wrap_error(
    exc: BaseException,
    code: ErrorCode = ErrorCode.INTERNAL_ERROR,
    *,
    internal_message: str | None = None,
    context: dict[str, Any] | None = None,
) -> AppError:
    """Wrap an unexpected exception into a typed AppError while preserving its cause."""
    if isinstance(exc, AppError):
        return exc
    return AppError(
        internal_message or str(exc) or type(exc).__name__,
        code=code,
        context=context,
        cause=exc,
    )
