from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp_errors import (  # noqa: E402
    ERROR_REGISTRY,
    ErrorCode,
    FetchError,
    IsolationError,
    McpError,
    Severity,
    wrap_error,
)


def test_registry_covers_all_codes() -> None:
    for code in ErrorCode:
        defn = ERROR_REGISTRY[code]
        assert defn.public_message
        assert defn.domain
        assert 400 <= defn.http_status <= 599


def test_public_vs_log_separation_and_cause_chain() -> None:
    root = RuntimeError("git failed: Authorization: Bearer topsecret_token_999")
    err = wrap_error(
        root,
        code=ErrorCode.FETCH_FAILED,
        context={"access_token": "ghp_abc", "repo": "org/repo"},
    )
    assert isinstance(err, McpError)
    assert err.__cause__ is root
    assert err.retryable is True
    pub = err.to_public_dict(request_id="r-42")
    assert pub["error"]["code"] == "fetch_failed"
    assert pub["error"]["domain"] == "fetch"
    assert pub["error"]["request_id"] == "r-42"
    assert "topsecret_token_999" not in pub["error"]["message"]
    log = err.to_log_dict()
    assert "topsecret_token_999" not in log["cause_message"]
    assert log["context"]["access_token"] == "[REDACTED]"
    assert log["context"]["repo"] == "org/repo"


def test_domain_subclasses() -> None:
    assert FetchError().code is ErrorCode.FETCH_FAILED
    iso = IsolationError("escape attempt")
    assert iso.severity is Severity.CRITICAL
    assert iso.retryable is False
