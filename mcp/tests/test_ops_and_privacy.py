"""Tests for startup config validation, audit log redaction, and privacy endpoints."""
from __future__ import annotations

import json
import logging
from pathlib import Path
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "api"))

from mcp_api.config_validation import validate_startup_config
from mcp_api import app as api_app
from mcp_api.logging_utils import AuditJsonFormatter, redact_secrets


def test_config_validation_production_fail_closed() -> None:
    bad = validate_startup_config({
        "ENCRYPP_ENV": "production",
        "MCP_AUTH_MODE": "invite_key",
        "GITHUB_FETCH_ENABLED": "true",
    })
    assert bad["ok"] is False
    assert any("invite_key" in e for e in bad["errors"])
    assert any("GITHUB_EGRESS_FIREWALL_VERIFIED" in e for e in bad["errors"])
    assert any("Private repository scanning is unavailable" in w for w in bad["warnings"])

    partial_app = validate_startup_config({
        "GITHUB_FETCH_ENABLED": "true",
        "GITHUB_APP_ID": "12345",
    })
    assert any("GITHUB_APP_PRIVATE_KEY_FILE" in e for e in partial_app["errors"])

    override = validate_startup_config({
        "ENCRYPP_ENV": "production",
        "MCP_AUTH_MODE": "supabase",
        "SUPABASE_PROJECT_URL": "https://project-ref.supabase.co",
        "SUPABASE_PUBLISHABLE_KEY": "sb_publishable_test",
        "MCP_RESOURCE_URL": "https://mcp.example.com/mcp",
        "GITHUB_API_BASE_URL": "https://api.github.com.attacker.invalid",
    })
    assert any("GITHUB_API_BASE_URL" in e for e in override["errors"])

    good = validate_startup_config({
        "ENCRYPP_ENV": "production",
        "MCP_AUTH_MODE": "supabase",
        "SUPABASE_PROJECT_URL": "https://project-ref.supabase.co",
        "SUPABASE_PUBLISHABLE_KEY": "sb_publishable_test",
        "MCP_RESOURCE_URL": "https://mcp.example.com/mcp",
        "GITHUB_FETCH_ENABLED": "false",
    })
    assert good["ok"] is True
    assert good["billing_enabled"] is False


def test_billing_feature_is_off_by_default_and_requires_secrets(tmp_path: Path) -> None:
    assert validate_startup_config({"BILLING_ENABLED": "true"})["ok"] is False
    key = tmp_path / "stripe_key"
    webhook = tmp_path / "stripe_webhook"
    key.write_text("sk_test_placeholder", encoding="ascii")
    webhook.write_text("whsec_placeholder", encoding="ascii")
    cfg = validate_startup_config({
        "BILLING_ENABLED": "true",
        "STRIPE_SECRET_KEY_FILE": str(key),
        "STRIPE_WEBHOOK_SECRET_FILE": str(webhook),
    })
    assert cfg["ok"] is True
    assert cfg["billing_enabled"] is True


def test_billing_routes_are_hidden_when_flag_is_false() -> None:
    client = TestClient(api_app.app)
    host = {"host": api_app.ALLOWED_HOST}
    original_service = api_app._state.billing_service

    class FakeBillingService:
        def process_webhook(self, *, raw_body: bytes, signature_header: str):
            assert raw_body == b"{}"
            assert signature_header == "test-signature"
            return {"accepted": True}

    try:
        api_app.configure_runtime(billing_enabled=False)
        assert client.get("/account/plans", headers=host).status_code == 404
        assert client.post("/account/billing/checkout", headers=host, json={}).status_code == 404
        assert client.post("/account/billing/portal", headers=host, json={}).status_code == 404
        assert client.post("/webhooks/stripe", headers=host, content=b"{}").status_code == 404
        # Enabled routes return the normal auth challenge instead of a feature 404.
        api_app.configure_runtime(billing_enabled=True, billing_service=FakeBillingService())
        assert client.get("/account/plans", headers=host).status_code == 401
        enabled = client.post(
            "/webhooks/stripe", headers={**host, "stripe-signature": "test-signature"}, content=b"{}"
        )
        assert enabled.status_code == 200
        assert enabled.json() == {"accepted": True}
    finally:
        api_app.configure_runtime(billing_enabled=False)
        api_app._state.billing_service = original_service


def test_audit_log_redacts_secrets_and_tokens() -> None:
    sample = (
        "auth=Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_value_here "
        "gh=ghs_1234567890abcdefghijklmnop "
        "stripe=sk_live_1234567890abcdefghij wh=whsec_1234567890abcdefghij"
    )
    cleaned = redact_secrets(sample)
    assert "ghs_123456" not in cleaned
    assert "sk_live_123456" not in cleaned
    assert "whsec_123456" not in cleaned
    assert "sig_value_here" not in cleaned

    fmt = AuditJsonFormatter()
    rec = logging.LogRecord("encrypp.mcp", logging.INFO, "", 0, sample, (), None)
    rec.audit_fields = {"authorization": "Bearer secret", "source_code": "raw code", "tool": "start_scan"}
    parsed = json.loads(fmt.format(rec))
    assert parsed["authorization"] == "[REDACTED]"
    assert parsed["source_code"] == "[REDACTED]"
    assert parsed["tool"] == "start_scan"
