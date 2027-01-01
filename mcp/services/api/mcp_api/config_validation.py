"""Fail-closed startup configuration validation for hosted MCP deployments."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp_api.oauth_metadata import resolve_auth_mode
from mcp_api.billing import is_billing_enabled
from mcp_api.research import is_research_enabled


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
        if not audience or any(ch.isspace() for ch in audience) or "," in audience:
            errors.append("SUPABASE_AUDIENCE must be a single non-empty audience identifier or HTTPS URL.")
        elif audience != "authenticated" and not audience.startswith("https://") and audience != "encrypp-mcp":
            errors.append("SUPABASE_AUDIENCE must be 'authenticated', 'encrypp-mcp', or an HTTPS MCP resource URL.")
        elif is_prod and audience == "authenticated":
            warnings.append(
                "SUPABASE_AUDIENCE is still set to general 'authenticated'; enable the Supabase custom access-token "
                "hook and migrate to an Encrypp-MCP-specific audience to reject web session tokens."
            )
        transition_raw = env.get("SUPABASE_TRANSITION_AUDIENCES", "").strip()
        if transition_raw:
            parts = [p.strip() for p in transition_raw.split(",")]
            if any(not p or any(ch.isspace() for ch in p) for p in parts):
                errors.append("SUPABASE_TRANSITION_AUDIENCES must be a comma-separated list of non-empty audience values.")
            elif is_prod:
                warnings.append("SUPABASE_TRANSITION_AUDIENCES is set; remove it once custom access-token hook rollout is complete.")
        if is_prod and not env.get("SUPABASE_PUBLISHABLE_KEY", "").strip().startswith("sb_publishable_"):
            errors.append("SUPABASE_PUBLISHABLE_KEY must be a Supabase publishable key for the hosted OAuth consent UI.")
        resource = env.get("MCP_RESOURCE_URL", "").strip()
        if not resource.startswith("https://"):
            errors.append("MCP_RESOURCE_URL must be an HTTPS URL when Supabase auth is enabled.")
        compat_resource = env.get("MCP_COMPAT_RESOURCE_URL", "").strip()
        if compat_resource and not compat_resource.startswith("https://"):
            errors.append("MCP_COMPAT_RESOURCE_URL must be an HTTPS URL when set.")

    if is_prod:
        if env.get("MCP_ALLOW_SAMPLE_FIXTURE_IN_DEV", "false").strip().lower() == "true":
            errors.append("MCP_ALLOW_SAMPLE_FIXTURE_IN_DEV is forbidden in hosted/production environments.")
        if env.get("SUPABASE_JWKS_URL", "").strip():
            errors.append("SUPABASE_JWKS_URL override is forbidden in hosted/production environments.")
        for var, expected in (
            ("GITHUB_API_BASE_URL", "https://api.github.com"),
            ("GITHUB_OAUTH_BASE_URL", "https://github.com"),
        ):
            configured = env.get(var, expected).strip().rstrip("/")
            if configured != expected:
                errors.append(f"{var} must use the official GitHub endpoint in hosted/production mode.")

    gh_fetch = env.get("GITHUB_FETCH_ENABLED", "false").strip().lower() == "true"
    if gh_fetch:
        app_id = env.get("GITHUB_APP_ID", "").strip()
        pk_file = env.get("GITHUB_APP_PRIVATE_KEY_FILE", "").strip()
        if app_id and (not pk_file or not Path(pk_file).is_file() or Path(pk_file).stat().st_size == 0):
            errors.append("GITHUB_APP_PRIVATE_KEY_FILE is missing or unreadable; private repository fetch cannot start.")
        if not app_id:
            warnings.append("Private repository scanning is unavailable without a GitHub App; public scanning remains available.")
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

    research_flag = env.get("RESEARCH_ENABLED", "false").strip().lower()
    if research_flag not in {"true", "false"}:
        errors.append("RESEARCH_ENABLED must be true or false.")
    research_enabled = is_research_enabled(env)
    if research_enabled:
        ingest_url = env.get("RESEARCH_INGEST_URL", "http://research-ingest:8080").strip()
        if not ingest_url.startswith(("http://", "https://")):
            errors.append("RESEARCH_INGEST_URL must be an internal HTTP/HTTPS URL when RESEARCH_ENABLED=true.")
        for var in ("RESEARCH_INGEST_TOKEN_FILE", "RESEARCH_PSEUDONYM_SALT_FILE"):
            path = env.get(var, "").strip()
            if not path or not Path(path).is_file() or Path(path).stat().st_size == 0:
                errors.append(f"{var} must reference a nonempty file when RESEARCH_ENABLED=true.")

    return {
        "ok": len(errors) == 0,
        "environment": deploy_env,
        "auth_mode": auth_mode,
        "github_fetch_enabled": gh_fetch,
        "gap_finder_enabled": gap_enabled,
        "billing_enabled": billing_enabled,
        "research_enabled": research_enabled,
        "errors": errors,
        "warnings": warnings,
    }
