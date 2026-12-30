"""Tests for Stripe billing adapter, webhooks, credits ledger, and plan catalog."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from uuid import UUID, uuid4

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "api"))

from mcp_api.billing import (
    BillingError,
    PostgresCreditLedger,
    StripeBillingService,
    StripeConfig,
    load_plan_catalog,
    sign_stripe_payload,
    verify_stripe_signature,
)


class _R:
    def __init__(self, rows):
        self._rows = rows

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class _FakeBillingDB:
    def __init__(self, acct_id: UUID) -> None:
        self.accounts = {acct_id}
        self.events: set[tuple[str, str]] = set()
        self.customers: dict[str, UUID] = {}
        self.subs: dict[str, dict] = {}
        self.entitlements: dict[UUID, dict] = {}
        self.credits: list[dict] = []
        self.credit_keys: set[str] = set()

    def __call__(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql: str, params=()):
        s = " ".join(sql.split())
        if s.startswith("INSERT INTO mcp.webhook_events"):
            ev_id, ev_type = params
            if ("stripe", ev_id) in self.events:
                return _R([])
            self.events.add(("stripe", ev_id))
            return _R([{"event_id": ev_id}])
        if s.startswith("SELECT account_id FROM mcp.billing_customers"):
            cid = params[0]
            return _R([{"account_id": self.customers[cid]}] if cid in self.customers else [])
        if s.startswith("SELECT id FROM mcp.accounts WHERE id=%s"):
            aid = params[0]
            return _R([{"id": aid}] if aid in self.accounts else [])
        if s.startswith("SELECT id FROM mcp.accounts WHERE id = %s FOR UPDATE"):
            aid = params[0]
            return _R([{"id": aid}] if aid in self.accounts else [])
        if s.startswith("INSERT INTO mcp.billing_customers"):
            aid, cid = params
            self.customers[cid] = aid
            return _R([])
        if s.startswith("INSERT INTO mcp.billing_subscriptions"):
            aid, sub_id, plan, status, ps, pe, cancel = params
            self.subs[sub_id] = {
                "account_id": aid, "subscription_id": sub_id, "plan_code": plan,
                "status": status, "period_start": ps, "period_end": pe, "cancel_at_period_end": cancel,
            }
            return _R([])
        if s.startswith("UPDATE mcp.billing_subscriptions SET status = 'canceled'"):
            sub_id = params[0]
            if sub_id in self.subs:
                self.subs[sub_id]["status"] = "canceled"
            return _R([])
        if s.startswith("UPDATE mcp.billing_subscriptions SET status = 'past_due'"):
            sub_id = params[0]
            if sub_id in self.subs:
                self.subs[sub_id]["status"] = "past_due"
            return _R([])
        if s.startswith("SELECT mcp.upsert_entitlement("):
            (aid, plan, status, provider, ext_ref, max_day, max_conc, max_q, max_mb, max_sec, pub, priv, gf, ps, pe) = params
            self.entitlements[aid] = {
                "account_id": aid, "plan_code": plan, "status": status, "provider": provider,
                "external_ref": ext_ref, "max_scans_per_day": max_day, "max_concurrent_scans": max_conc,
                "max_queued_scans": max_q, "max_repo_mb": max_mb, "max_scan_seconds": max_sec,
                "allow_github_public": pub, "allow_github_private": priv, "allow_gap_finder": gf,
                "period_start": ps, "period_end": pe,
            }
            return _R([])
        if s.startswith("SELECT * FROM mcp.entitlements WHERE account_id"):
            aid = params[0]
            return _R([self.entitlements[aid]] if aid in self.entitlements else [])
        if s.startswith("SELECT plan_code FROM mcp.entitlements WHERE account_id"):
            aid = params[0]
            return _R([{"plan_code": self.entitlements[aid]["plan_code"]}] if aid in self.entitlements else [])
        if s.startswith("SELECT coalesce(sum(delta), 0) AS bal FROM mcp.credit_ledger"):
            aid = params[0]
            return _R([{"bal": sum(c["delta"] for c in self.credits if c["account_id"] == aid)}])
        if s.startswith("SELECT id FROM mcp.credit_ledger WHERE idempotency_key"):
            return _R([{"id": "exists"}] if params[0] in self.credit_keys else [])
        if s.startswith("INSERT INTO mcp.credit_ledger"):
            aid, delta, idem = params[0], params[1], params[2]
            if idem in self.credit_keys:
                return _R([])
            self.credit_keys.add(idem)
            self.credits.append({"account_id": aid, "delta": delta, "idempotency_key": idem})
            return _R([{"id": idem}])
        return _R([])


def test_stripe_signature_verification() -> None:
    secret = b"whsec_test_123456"
    body = b'{"id":"evt_1"}'
    now = int(time.time())
    sig = sign_stripe_payload(body, secret, timestamp=now)
    assert verify_stripe_signature(raw_body=body, signature_header=sig, webhook_secret=secret, now=now)
    assert not verify_stripe_signature(raw_body=body + b" ", signature_header=sig, webhook_secret=secret, now=now)
    assert not verify_stripe_signature(raw_body=body, signature_header=sig, webhook_secret=secret, now=now + 600, tolerance_seconds=300)


def test_stripe_webhook_lifecycle_idempotency_and_credits() -> None:
    acct_id = uuid4()
    db = _FakeBillingDB(acct_id)
    secret = b"whsec_test_billing"
    catalog = load_plan_catalog({})
    assert catalog["pricing_finalized"] is False
    catalog["plans"]["pro"]["stripe_price_id"] = "price_pro_test"
    catalog["plans"]["pro"]["included_monthly_credits"] = 100

    svc = StripeBillingService(
        StripeConfig(
            secret_key="sk_test_fake",
            webhook_secret=secret,
            price_to_plan={"price_pro_test": "pro"},
        ),
        db_factory=db,
        plan_catalog=catalog,
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, json={"id": "cs_123", "url": "https://checkout.stripe.test/cs_123"})
            )
        ),
    )

    def send(evt: dict):
        raw = json.dumps(evt).encode()
        sig = sign_stripe_payload(raw, secret)
        return svc.process_webhook(raw_body=raw, signature_header=sig)

    # 1. Invalid signature rejected.
    with pytest.raises(BillingError) as exc:
        svc.process_webhook(raw_body=b"{}", signature_header="t=1,v1=bad")
    assert exc.value.status_code == 401

    # 2. Subscription created -> activates Pro entitlement.
    now = int(time.time())
    r1 = send({
        "id": "evt_sub_1",
        "type": "customer.subscription.created",
        "data": {"object": {
            "id": "sub_1", "customer": "cus_1", "status": "active",
            "metadata": {"account_id": str(acct_id), "plan_code": "pro"},
            "items": {"data": [{"price": {"id": "price_pro_test"}}]},
            "current_period_start": now, "current_period_end": now + 2592000,
        }},
    })
    assert r1["duplicate"] is False
    assert db.entitlements[acct_id]["plan_code"] == "pro"
    assert db.entitlements[acct_id]["allow_gap_finder"] is True

    # Replay is idempotent.
    r1_dup = send({"id": "evt_sub_1", "type": "customer.subscription.created", "data": {"object": {}}})
    assert r1_dup["duplicate"] is True

    # 3. invoice.paid grants monthly credits once.
    send({"id": "evt_inv_1", "type": "invoice.paid", "data": {"object": {"id": "in_1", "customer": "cus_1"}}})
    send({"id": "evt_inv_1_retry", "type": "invoice.paid", "data": {"object": {"id": "in_1", "customer": "cus_1"}}})
    with db() as conn:
        assert PostgresCreditLedger.balance(conn, account_id=acct_id) == 100
        assert PostgresCreditLedger.reserve(conn, account_id=acct_id, amount=40, idempotency_key="res-1") is True
        assert PostgresCreditLedger.balance(conn, account_id=acct_id) == 60
        assert PostgresCreditLedger.reserve(conn, account_id=acct_id, amount=100, idempotency_key="res-too-big") is False
        assert PostgresCreditLedger.refund(conn, account_id=acct_id, amount=40, idempotency_key="ref-1") is True
        assert PostgresCreditLedger.balance(conn, account_id=acct_id) == 100

    # 4. payment_failed marks past_due.
    send({"id": "evt_fail_1", "type": "invoice.payment_failed", "data": {"object": {"customer": "cus_1", "subscription": "sub_1"}}})
    assert db.entitlements[acct_id]["status"] == "past_due"

    # 5. subscription deleted downgrades to free.
    send({"id": "evt_del_1", "type": "customer.subscription.deleted", "data": {"object": {"id": "sub_1", "customer": "cus_1"}}})
    assert db.entitlements[acct_id]["plan_code"] == "free"
    assert db.entitlements[acct_id]["allow_gap_finder"] is False

    # 6. Checkout session creation works against fake Stripe endpoint.
    sess = svc.create_checkout_session(
        account_id=str(acct_id),
        plan_code="pro",
        success_url="https://app.example.com/ok",
        cancel_url="https://app.example.com/cancel",
    )
    assert sess["session_id"] == "cs_123"
