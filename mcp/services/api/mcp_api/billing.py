"""Provider-independent billing catalog, Stripe webhook adapter, and credit ledger.

No final prices or production quota guarantees are baked in: ``PLAN_DEFAULTS``
are conservative placeholders until owner benchmarks and pricing are supplied
via ``PLAN_CATALOG_FILE`` or ``PLAN_CATALOG_JSON``.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import time
from typing import Any
from urllib.parse import urlencode
from uuid import UUID

import httpx

from mcp_api.entitlements import PLAN_DEFAULTS

DEFAULT_STRIPE_API_BASE = "https://api.stripe.com"
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300


def is_billing_enabled(env: Mapping[str, str] = os.environ) -> bool:
    """Customer-facing Stripe billing is opt-in; entitlements remain independent."""
    return env.get("BILLING_ENABLED", "false").strip().lower() == "true"


class BillingError(Exception):
    """Safe error raised by billing, webhook, or credit operations."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class StripeConfig:
    secret_key: str | None = None
    webhook_secret: bytes | None = None
    api_base_url: str = DEFAULT_STRIPE_API_BASE
    webhook_tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS
    price_to_plan: Mapping[str, str] | None = None

    @property
    def is_api_configured(self) -> bool:
        return bool(self.secret_key)

    @property
    def is_webhook_configured(self) -> bool:
        return bool(self.webhook_secret)


def load_plan_catalog(env: Mapping[str, str] = os.environ) -> dict[str, Any]:
    """Load configurable plan catalog without claiming finalized pricing."""
    override_file = env.get("PLAN_CATALOG_FILE", "").strip()
    override_json = env.get("PLAN_CATALOG_JSON", "").strip()
    if override_file:
        data = json.loads(Path(override_file).read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("plans"), dict):
            return data
    if override_json:
        data = json.loads(override_json)
        if isinstance(data, dict) and isinstance(data.get("plans"), dict):
            return data
    return {
        "pricing_finalized": False,
        "currency": "usd",
        "plans": {
            plan_code: {
                "limits": dict(limits),
                "stripe_price_id": env.get(f"STRIPE_PRICE_{plan_code.upper()}", "").strip() or None,
                "included_monthly_credits": 0,
            }
            for plan_code, limits in PLAN_DEFAULTS.items()
        },
    }


def load_stripe_config_from_env(env: Mapping[str, str] = os.environ) -> StripeConfig:
    sk_file = env.get("STRIPE_SECRET_KEY_FILE", "").strip()
    wh_file = env.get("STRIPE_WEBHOOK_SECRET_FILE", "").strip()
    sk = Path(sk_file).read_text(encoding="utf-8").strip() if sk_file and Path(sk_file).is_file() else None
    wh = Path(wh_file).read_bytes().strip() if wh_file and Path(wh_file).is_file() else None
    catalog = load_plan_catalog(env)
    price_to_plan: dict[str, str] = {}
    for plan_code, entry in catalog.get("plans", {}).items():
        if isinstance(entry, Mapping):
            pid = entry.get("stripe_price_id")
            if isinstance(pid, str) and pid.strip():
                price_to_plan[pid.strip()] = plan_code
    return StripeConfig(
        secret_key=sk,
        webhook_secret=wh,
        api_base_url=env.get("STRIPE_API_BASE_URL", DEFAULT_STRIPE_API_BASE).strip().rstrip("/"),
        webhook_tolerance_seconds=int(env.get("STRIPE_WEBHOOK_TOLERANCE_SECONDS", str(DEFAULT_WEBHOOK_TOLERANCE_SECONDS))),
        price_to_plan=price_to_plan,
    )


def sign_stripe_payload(payload: bytes, secret: bytes, *, timestamp: int | None = None) -> str:
    """Create a Stripe-Signature header value (used by tests and verification)."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    signed = f"{ts}.".encode("ascii") + payload
    sig = hmac.new(secret, signed, sha256).hexdigest()
    return f"t={ts},v1={sig}"


def verify_stripe_signature(
    *,
    raw_body: bytes,
    signature_header: str,
    webhook_secret: bytes,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | None = None,
) -> bool:
    """Verify Stripe's ``Stripe-Signature`` header (HMAC-SHA256 + timestamp window)."""
    if not webhook_secret or not signature_header:
        return False
    timestamp: int | None = None
    v1_sigs: list[str] = []
    for part in signature_header.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep:
            continue
        if key == "t" and value.isdigit():
            timestamp = int(value)
        elif key == "v1" and value:
            v1_sigs.append(value)
    if timestamp is None or not v1_sigs:
        return False
    current = int(time.time()) if now is None else int(now)
    if tolerance_seconds >= 0 and abs(current - timestamp) > tolerance_seconds:
        return False
    signed = f"{timestamp}.".encode("ascii") + raw_body
    expected = hmac.new(webhook_secret, signed, sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in v1_sigs)


def _ts_to_dt(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(value, tz=timezone.utc)
    return None


def _upsert_entitlement(
    conn,
    *,
    account_id: UUID,
    plan_code: str,
    status: str,
    provider: str,
    external_ref: str | None,
    limits: Mapping[str, Any],
    period_start: datetime | None,
    period_end: datetime | None,
) -> None:
    ent_status = status if status in ("active", "past_due", "canceled", "expired") else "active"
    if status == "trialing":
        ent_status = "active"
    elif status == "incomplete":
        ent_status = "past_due"
    conn.execute(
        """SELECT mcp.upsert_entitlement(
               %s, %s, %s, %s, %s,
               %s, %s, %s, %s, %s,
               %s, %s, %s, %s, %s
           )""",
        (
            account_id,
            plan_code,
            ent_status,
            provider,
            external_ref,
            int(limits["max_scans_per_day"]),
            int(limits["max_concurrent_scans"]),
            int(limits["max_queued_scans"]),
            int(limits["max_repo_mb"]),
            int(limits["max_scan_seconds"]),
            bool(limits["allow_github_public"]),
            bool(limits["allow_github_private"]),
            bool(limits["allow_gap_finder"]),
            period_start or datetime.now(timezone.utc),
            period_end,
        ),
    )


class PostgresCreditLedger:
    """Append-only idempotent credit ledger backed by ``mcp.credit_ledger``."""

    @staticmethod
    def balance(conn, *, account_id: UUID) -> int:
        row = conn.execute(
            "SELECT coalesce(sum(delta), 0) AS bal FROM mcp.credit_ledger WHERE account_id = %s",
            (account_id,),
        ).fetchone()
        return int(row["bal"]) if row else 0

    @staticmethod
    def grant(
        conn,
        *,
        account_id: UUID,
        amount: int,
        idempotency_key: str,
        reference_id: str | None = None,
        note: str | None = None,
    ) -> bool:
        if amount <= 0:
            raise ValueError("Credit grant amount must be positive")
        row = conn.execute(
            """INSERT INTO mcp.credit_ledger (account_id, delta, kind, idempotency_key, reference_id, note)
               VALUES (%s, %s, 'grant', %s, %s, %s)
               ON CONFLICT (idempotency_key) DO NOTHING
            RETURNING id""",
            (account_id, amount, idempotency_key, reference_id, note),
        ).fetchone()
        return row is not None

    @staticmethod
    def reserve(
        conn,
        *,
        account_id: UUID,
        amount: int,
        idempotency_key: str,
        reference_id: str | None = None,
    ) -> bool:
        if amount <= 0:
            raise ValueError("Credit reserve amount must be positive")
        conn.execute("SELECT id FROM mcp.accounts WHERE id = %s FOR UPDATE", (account_id,))
        existing = conn.execute(
            "SELECT id FROM mcp.credit_ledger WHERE idempotency_key = %s",
            (idempotency_key,),
        ).fetchone()
        if existing is not None:
            return True
        if PostgresCreditLedger.balance(conn, account_id=account_id) < amount:
            return False
        conn.execute(
            """INSERT INTO mcp.credit_ledger (account_id, delta, kind, idempotency_key, reference_id)
               VALUES (%s, %s, 'reserve', %s, %s)""",
            (account_id, -amount, idempotency_key, reference_id),
        )
        return True

    @staticmethod
    def refund(
        conn,
        *,
        account_id: UUID,
        amount: int,
        idempotency_key: str,
        reference_id: str | None = None,
    ) -> bool:
        if amount <= 0:
            raise ValueError("Credit refund amount must be positive")
        row = conn.execute(
            """INSERT INTO mcp.credit_ledger (account_id, delta, kind, idempotency_key, reference_id)
               VALUES (%s, %s, 'refund', %s, %s)
               ON CONFLICT (idempotency_key) DO NOTHING
            RETURNING id""",
            (account_id, amount, idempotency_key, reference_id),
        ).fetchone()
        return row is not None


class StripeBillingService:
    """Handles verified Stripe webhooks, subscription lifecycle, and account billing APIs."""

    def __init__(
        self,
        config: StripeConfig,
        *,
        db_factory: Any,
        plan_catalog: dict[str, Any] | None = None,
        http_client: Any = None,
    ) -> None:
        self.config = config
        self._db_factory = db_factory
        self._catalog = plan_catalog or load_plan_catalog({})
        self._http = http_client

    def get_catalog(self) -> dict[str, Any]:
        return self._catalog

    def _plan_limits(self, plan_code: str) -> tuple[str, dict[str, Any]]:
        plans = self._catalog.get("plans", {})
        if plan_code in plans and isinstance(plans[plan_code], Mapping) and isinstance(plans[plan_code].get("limits"), Mapping):
            return plan_code, dict(plans[plan_code]["limits"])
        if plan_code in PLAN_DEFAULTS:
            return plan_code, dict(PLAN_DEFAULTS[plan_code])
        return "free", dict(PLAN_DEFAULTS["free"])

    def _resolve_plan_from_subscription(self, sub_obj: Mapping[str, Any]) -> str:
        meta = sub_obj.get("metadata") or {}
        if isinstance(meta, Mapping) and isinstance(meta.get("plan_code"), str):
            code = meta["plan_code"].strip()
            if code in PLAN_DEFAULTS or code in self._catalog.get("plans", {}):
                return code
        items = ((sub_obj.get("items") or {}).get("data")) or []
        price_map = self.config.price_to_plan or {}
        for item in items:
            if not isinstance(item, Mapping):
                continue
            price = item.get("price") or {}
            pid = price.get("id")
            if isinstance(pid, str) and pid in price_map:
                return price_map[pid]
        return "free"

    def _resolve_account_for_customer(self, conn, customer_id: str | None, metadata: Mapping[str, Any] | None) -> UUID | None:
        if customer_id:
            row = conn.execute(
                "SELECT account_id FROM mcp.billing_customers WHERE provider='stripe' AND customer_id=%s",
                (customer_id,),
            ).fetchone()
            if row:
                return row["account_id"] if isinstance(row["account_id"], UUID) else UUID(str(row["account_id"]))
        if isinstance(metadata, Mapping) and isinstance(metadata.get("account_id"), str):
            try:
                acct_uuid = UUID(metadata["account_id"].strip())
            except ValueError:
                return None
            exists = conn.execute("SELECT id FROM mcp.accounts WHERE id=%s", (acct_uuid,)).fetchone()
            if exists and customer_id:
                conn.execute(
                    """INSERT INTO mcp.billing_customers (account_id, provider, customer_id)
                       VALUES (%s, 'stripe', %s)
                       ON CONFLICT (account_id) DO UPDATE SET customer_id=EXCLUDED.customer_id""",
                    (acct_uuid, customer_id),
                )
            return acct_uuid if exists else None
        return None

    def process_webhook(
        self,
        *,
        raw_body: bytes,
        signature_header: str,
        now: int | None = None,
    ) -> dict[str, Any]:
        if not self.config.is_webhook_configured:
            raise BillingError("billing_webhook_not_configured", "Stripe webhook secret is not configured.", 503)
        assert self.config.webhook_secret is not None
        if not verify_stripe_signature(
            raw_body=raw_body,
            signature_header=signature_header,
            webhook_secret=self.config.webhook_secret,
            tolerance_seconds=self.config.webhook_tolerance_seconds,
            now=now,
        ):
            raise BillingError("invalid_signature", "Invalid Stripe webhook signature.", 401)
        try:
            event = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BillingError("invalid_json", "Webhook payload must be valid JSON.", 400) from None
        event_id = event.get("id")
        event_type = event.get("type")
        obj = (event.get("data") or {}).get("object")
        if not isinstance(event_id, str) or not event_id or not isinstance(event_type, str) or not isinstance(obj, Mapping):
            raise BillingError("invalid_event", "Malformed Stripe event payload.", 400)

        with self._db_factory() as conn:
            inserted = conn.execute(
                """INSERT INTO mcp.webhook_events (provider, event_id, event_type, outcome)
                   VALUES ('stripe', %s, %s, 'processed')
                   ON CONFLICT (provider, event_id) DO NOTHING
                RETURNING event_id""",
                (event_id[:128], event_type[:96]),
            ).fetchone()
            if inserted is None:
                return {"accepted": True, "duplicate": True, "event_type": event_type}

            if event_type == "checkout.session.completed":
                customer_id = obj.get("customer") if isinstance(obj.get("customer"), str) else None
                meta = obj.get("metadata") if isinstance(obj.get("metadata"), Mapping) else None
                acct_uuid = self._resolve_account_for_customer(conn, customer_id, meta)
                if acct_uuid is not None and meta:
                    credits_raw = meta.get("grant_credits")
                    if credits_raw is not None:
                        try:
                            credits = int(credits_raw)
                        except (TypeError, ValueError):
                            credits = 0
                        if credits > 0:
                            PostgresCreditLedger.grant(
                                conn,
                                account_id=acct_uuid,
                                amount=credits,
                                idempotency_key=f"stripe:event:{event_id}",
                                reference_id=str(obj.get("id") or event_id),
                                note="checkout_credit_grant",
                            )

            elif event_type in ("customer.subscription.created", "customer.subscription.updated"):
                customer_id = obj.get("customer") if isinstance(obj.get("customer"), str) else None
                sub_id = obj.get("id") if isinstance(obj.get("id"), str) else None
                meta = obj.get("metadata") if isinstance(obj.get("metadata"), Mapping) else None
                acct_uuid = self._resolve_account_for_customer(conn, customer_id, meta)
                if acct_uuid is not None and sub_id:
                    plan_code, limits = self._plan_limits(self._resolve_plan_from_subscription(obj))
                    raw_status = str(obj.get("status") or "active")
                    status = raw_status if raw_status in ("active", "trialing", "past_due", "canceled", "incomplete") else "active"
                    p_start = _ts_to_dt(obj.get("current_period_start"))
                    p_end = _ts_to_dt(obj.get("current_period_end"))
                    cancel_at_end = bool(obj.get("cancel_at_period_end", False))
                    conn.execute(
                        """INSERT INTO mcp.billing_subscriptions
                           (account_id, provider, subscription_id, plan_code, status,
                            period_start, period_end, cancel_at_period_end, updated_at)
                           VALUES (%s, 'stripe', %s, %s, %s, %s, %s, %s, now())
                           ON CONFLICT (provider, subscription_id) DO UPDATE SET
                             plan_code = EXCLUDED.plan_code,
                             status = EXCLUDED.status,
                             period_start = EXCLUDED.period_start,
                             period_end = EXCLUDED.period_end,
                             cancel_at_period_end = EXCLUDED.cancel_at_period_end,
                             updated_at = now()""",
                        (acct_uuid, sub_id, plan_code, status, p_start, p_end, cancel_at_end),
                    )
                    _upsert_entitlement(
                        conn,
                        account_id=acct_uuid,
                        plan_code=plan_code,
                        status=status,
                        provider="stripe",
                        external_ref=sub_id,
                        limits=limits,
                        period_start=p_start,
                        period_end=p_end,
                    )

            elif event_type == "customer.subscription.deleted":
                customer_id = obj.get("customer") if isinstance(obj.get("customer"), str) else None
                sub_id = obj.get("id") if isinstance(obj.get("id"), str) else None
                meta = obj.get("metadata") if isinstance(obj.get("metadata"), Mapping) else None
                acct_uuid = self._resolve_account_for_customer(conn, customer_id, meta)
                if sub_id:
                    conn.execute(
                        """UPDATE mcp.billing_subscriptions
                              SET status = 'canceled', cancel_at_period_end = false, updated_at = now()
                            WHERE provider = 'stripe' AND subscription_id = %s""",
                        (sub_id,),
                    )
                if acct_uuid is not None:
                    free_code, free_limits = self._plan_limits("free")
                    _upsert_entitlement(
                        conn,
                        account_id=acct_uuid,
                        plan_code=free_code,
                        status="active",
                        provider="stripe",
                        external_ref=sub_id,
                        limits=free_limits,
                        period_start=datetime.now(timezone.utc),
                        period_end=None,
                    )

            elif event_type == "invoice.payment_failed":
                customer_id = obj.get("customer") if isinstance(obj.get("customer"), str) else None
                sub_id = obj.get("subscription") if isinstance(obj.get("subscription"), str) else None
                acct_uuid = self._resolve_account_for_customer(conn, customer_id, None)
                if sub_id:
                    conn.execute(
                        """UPDATE mcp.billing_subscriptions
                              SET status = 'past_due', updated_at = now()
                            WHERE provider = 'stripe' AND subscription_id = %s""",
                        (sub_id,),
                    )
                if acct_uuid is not None:
                    ent = conn.execute(
                        "SELECT * FROM mcp.entitlements WHERE account_id = %s",
                        (acct_uuid,),
                    ).fetchone()
                    if ent is not None:
                        _upsert_entitlement(
                            conn,
                            account_id=acct_uuid,
                            plan_code=ent["plan_code"],
                            status="past_due",
                            provider="stripe",
                            external_ref=sub_id or ent.get("external_ref"),
                            limits=ent,
                            period_start=ent.get("period_start"),
                            period_end=ent.get("period_end"),
                        )

            elif event_type == "invoice.paid":
                customer_id = obj.get("customer") if isinstance(obj.get("customer"), str) else None
                invoice_id = obj.get("id") if isinstance(obj.get("id"), str) else event_id
                acct_uuid = self._resolve_account_for_customer(conn, customer_id, None)
                if acct_uuid is not None:
                    ent = conn.execute(
                        "SELECT plan_code FROM mcp.entitlements WHERE account_id = %s",
                        (acct_uuid,),
                    ).fetchone()
                    if ent is not None:
                        plan_entry = self._catalog.get("plans", {}).get(ent["plan_code"], {})
                        credits = int(plan_entry.get("included_monthly_credits", 0)) if isinstance(plan_entry, Mapping) else 0
                        if credits > 0:
                            PostgresCreditLedger.grant(
                                conn,
                                account_id=acct_uuid,
                                amount=credits,
                                idempotency_key=f"stripe:invoice:{invoice_id}",
                                reference_id=invoice_id,
                                note="monthly_plan_credits",
                            )

        return {"accepted": True, "duplicate": False, "event_type": event_type}

    def create_checkout_session(
        self,
        *,
        account_id: str,
        plan_code: str,
        success_url: str,
        cancel_url: str,
    ) -> dict[str, str]:
        if not self.config.is_api_configured:
            raise BillingError("billing_not_configured", "Stripe API credentials are not configured.", 503)
        plan_entry = self._catalog.get("plans", {}).get(plan_code)
        if not isinstance(plan_entry, Mapping) or not plan_entry.get("stripe_price_id"):
            raise BillingError("invalid_plan", "Selected plan is not configured for Stripe checkout.", 400)
        form = urlencode(
            {
                "mode": "subscription",
                "success_url": success_url,
                "cancel_url": cancel_url,
                "line_items[0][price]": str(plan_entry["stripe_price_id"]),
                "line_items[0][quantity]": "1",
                "metadata[account_id]": account_id,
                "metadata[plan_code]": plan_code,
                "subscription_data[metadata][account_id]": account_id,
                "subscription_data[metadata][plan_code]": plan_code,
            }
        )
        client = self._http or httpx.Client(follow_redirects=False, timeout=15.0)
        owns_client = self._http is None
        try:
            resp = client.post(
                f"{self.config.api_base_url}/v1/checkout/sessions",
                content=form,
                headers={
                    "Authorization": f"Bearer {self.config.secret_key}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            if resp.status_code not in (200, 201):
                raise BillingError("stripe_error", "Could not create checkout session.", 502)
            data = resp.json()
            return {"session_id": str(data.get("id") or ""), "url": str(data.get("url") or "")}
        finally:
            if owns_client:
                client.close()

    def create_portal_session(self, *, account_id: str, return_url: str) -> dict[str, str]:
        if not self.config.is_api_configured:
            raise BillingError("billing_not_configured", "Stripe API credentials are not configured.", 503)
        with self._db_factory() as conn:
            row = conn.execute(
                "SELECT customer_id FROM mcp.billing_customers WHERE account_id=%s AND provider='stripe'",
                (UUID(account_id),),
            ).fetchone()
        if row is None:
            raise BillingError("no_billing_customer", "No Stripe customer is linked to this account.", 404)
        form = urlencode({"customer": str(row["customer_id"]), "return_url": return_url})
        client = self._http or httpx.Client(follow_redirects=False, timeout=15.0)
        owns_client = self._http is None
        try:
            resp = client.post(
                f"{self.config.api_base_url}/v1/billing_portal/sessions",
                content=form,
                headers={
                    "Authorization": f"Bearer {self.config.secret_key}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            if resp.status_code not in (200, 201):
                raise BillingError("stripe_error", "Could not create billing portal session.", 502)
            data = resp.json()
            return {"url": str(data.get("url") or "")}
        finally:
            if owns_client:
                client.close()

    def get_account_entitlement(self, *, account_id: str) -> dict[str, Any]:
        acct_uuid = UUID(account_id)
        with self._db_factory() as conn:
            row = conn.execute("SELECT * FROM mcp.entitlements WHERE account_id=%s", (acct_uuid,)).fetchone()
        if row is None:
            return {
                "plan_code": "hosted_sample",
                "status": "unconfigured",
                "capabilities": ["sample"],
                "limits": dict(PLAN_DEFAULTS["hosted_sample"]),
            }
        caps = ["sample"]
        if row["allow_github_public"]:
            caps.append("github_public")
        if row["allow_github_private"]:
            caps.append("github_private")
        if row["allow_gap_finder"]:
            caps.append("gap_finder")
        return {
            "plan_code": row["plan_code"],
            "status": row["status"],
            "provider": row["provider"],
            "capabilities": caps,
            "limits": {
                "max_scans_per_day": row["max_scans_per_day"],
                "max_concurrent_scans": row["max_concurrent_scans"],
                "max_queued_scans": row["max_queued_scans"],
                "max_repo_mb": row["max_repo_mb"],
                "max_scan_seconds": row["max_scan_seconds"],
                "allow_github_public": row["allow_github_public"],
                "allow_github_private": row["allow_github_private"],
                "allow_gap_finder": row["allow_gap_finder"],
            },
            "period_start": row["period_start"].isoformat() if row.get("period_start") else None,
            "period_end": row["period_end"].isoformat() if row.get("period_end") else None,
        }

    def get_account_usage(self, *, account_id: str) -> dict[str, Any]:
        acct_uuid = UUID(account_id)
        with self._db_factory() as conn:
            rows = conn.execute(
                """SELECT status, count(*) AS n, coalesce(sum(
                       CASE WHEN status='settled' THEN coalesce(settled_amount, reserved_amount)
                            ELSE reserved_amount END
                   ), 0) AS total_amount
                     FROM mcp.usage_reservations
                    WHERE account_id = %s
                      AND created_at >= date_trunc('day', now())
                 GROUP BY status""",
                (acct_uuid,),
            ).fetchall()
            credits = PostgresCreditLedger.balance(conn, account_id=acct_uuid)
        by_status = {r["status"]: {"count": int(r["n"]), "amount": int(r["total_amount"])} for r in rows}
        return {
            "window": "utc_day",
            "reservations_by_status": by_status,
            "credit_balance": credits,
        }
