from __future__ import annotations

import pytest

from encrypp_common.config import ConfigError as ConfigModuleError
from encrypp_common.errors import (
    ERROR_REGISTRY,
    AppError,
    ConfigError,
    ErrorCode,
    ExternalServiceError,
    RateLimitError,
    Severity,
    wrap_error,
)


def test_config_error_is_reexported_and_compatible() -> None:
    assert ConfigModuleError is ConfigError
    err = ConfigError("missing setting FOO")
    assert isinstance(err, RuntimeError)
    assert err.code is ErrorCode.CONFIG_MISSING
    assert err.severity is Severity.CRITICAL
    assert err.retryable is False
    public = err.to_public_dict(request_id="req-1")
    assert public["error"]["code"] == "CONFIG_MISSING"
    assert public["error"]["request_id"] == "req-1"
    assert "FOO" not in public["error"]["message"]


def test_cause_preservation_and_redaction() -> None:
    root = ValueError("upstream failed with Bearer supersecret12345")
    err = wrap_error(
        root,
        code=ErrorCode.EXTERNAL_SERVICE_ERROR,
        context={"token": "ghp_secret", "service": "github"},
    )
    assert isinstance(err, AppError)
    assert err.__cause__ is root
    log = err.to_log_dict()
    assert log["cause_type"] == "ValueError"
    assert "supersecret12345" not in log["cause_message"]
    assert "Bearer [REDACTED]" in log["cause_message"]
    assert log["context"]["token"] == "[REDACTED]"
    assert log["context"]["service"] == "github"
    assert "supersecret12345" not in err.to_public_dict()["error"]["message"]


def test_retryable_flag_and_registry_completeness() -> None:
    assert RateLimitError().retryable is True
    assert ExternalServiceError().retryable is True
    for code in ErrorCode:
        assert code in ERROR_REGISTRY
