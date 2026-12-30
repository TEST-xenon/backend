"""Fail-closed startup configuration validation for hosted MCP deployments."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp_api.oauth_metadata import resolve_auth_mode
from mcp_api.billing import is_billing_enabled


def validate_startup_config(env: Mapping[str, str]) -> dict[str, Any]:
    """Validate runtime environment settings and return a summary of errors/warnings.

    Never returns secret values.
    """
    errors: list[str] = []
    warnings: list[str] = []

    deploy_env = env.get("ENCRYPP_ENV", "local").strip().lower()
    is_prod = deploy_env in {"production", "hosted", "staging"}

    try:
        auth_mode = resolve_auth_mode(env)
    except ValueError as exc:
        errors.append(str(exc))
        auth_mode = "invalid"

    if is_prod and auth_mode == "invite_key":
        errors.append("MCP_AUTH_MODE=invite_key is disallowed in hosted/production environments.")
    if auth_mode == "supabase":
        project_url = env.get("SUPABASE_PROJECT_URL", "").strip().rstrip("/")
        parsed = urlparse(project_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path or parsed.query or parsed.fragment:
            errors.append("SUPABASE_PROJECT_URL must be the HTTPS origin of one Supabase project.")
        audience = env.get("SUPABASE_AUDIENCE", "authenticated").strip()
        if audience != "authenticated":
            errors.append("SUPABASE_AUDIENCE must be authenticated; custom audience hooks are not configured.")
        if is_prod and not env.get("SUPABASE_PUBLISHABLE_KEY", "").strip().startswith("sb_publishable_"):
            errors.append("SUPABASE_PUBLISHABLE_KEY must be a Supabase publishable key for the hosted OAuth consent UI.")
        resource = env.get("MCP_RESOURCE_URL", "").strip()
        if not resource.startswith("https://"):
            errors.append("MCP_RESOURCE_URL must be an HTTPS URL when Supabase auth is enabled.")

    if is_prod:
        for var, expected in (
            ("GITHUB_API_BASE_URL", "https://api.github.com"),
            ("GITHUB_OAUTH_BASE_URL", "https://github.com"),
        ):
            configured = env.get(var, expected).strip().rstrip("/")
            if configured != expected:
                errors.append(f"{var} must use the official GitHub endpoint in hosted/production mode.")

    gh_fetch = env.get("GITHUB_FETCH_ENABLED", "false").strip().lower() == "true"
    if gh_fetch:
        if not env.get("GITHUB_APP_ID", "").strip():
            errors.append("GITHUB_APP_ID is required when GITHUB_FETCH_ENABLED=true.")
        pk_file = env.get("GITHUB_APP_PRIVATE_KEY_FILE", "").strip()
        if not pk_file or not Path(pk_file).is_file():
            errors.append("GITHUB_APP_PRIVATE_KEY_FILE is missing or unreadable; repository fetch cannot start.")
        if not env.get("GITHUB_EGRESS_FIREWALL_VERIFIED", "").strip().lower() == "true" and is_prod:
            errors.append("GITHUB_EGRESS_FIREWALL_VERIFIED=true must be attested before enabling GITHUB_FETCH_ENABLED in production.")

    gap_enabled = env.get("GAP_FINDER_ENABLED", "false").strip().lower() == "true"
    if gap_enabled:
        rules_dir = env.get("GAP_FINDER_RULES_DIR", "").strip()
        if rules_dir and not Path(rules_dir).is_dir():
            errors.append("GAP_FINDER_RULES_DIR does not exist.")

    billing_flag = env.get("BILLING_ENABLED", "false").strip().lower()
    if billing_flag not in {"true", "false"}:
        errors.append("BILLING_ENABLED must be true or false.")
    billing_enabled = is_billing_enabled(env)
    if billing_enabled:
        for var in ("STRIPE_SECRET_KEY_FILE", "STRIPE_WEBHOOK_SECRET_FILE"):
            path = env.get(var, "").strip()
            if not path or not Path(path).is_file() or Path(path).stat().st_size == 0:
                errors.append(f"{var} must reference a nonempty file when BILLING_ENABLED=true.")
        if is_prod and env.get("STRIPE_API_BASE_URL", "https://api.stripe.com").strip().rstrip("/") != "https://api.stripe.com":
            errors.append("STRIPE_API_BASE_URL must use the official Stripe endpoint in hosted/production mode.")

    return {
        "ok": len(errors) == 0,
        "environment": deploy_env,
        "auth_mode": auth_mode,
        "github_fetch_enabled": gh_fetch,
        "gap_finder_enabled": gap_enabled,
        "billing_enabled": billing_enabled,
        "errors": errors,
        "warnings": warnings,
    }
