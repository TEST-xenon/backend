"""Tests for provider-independent entitlements and atomic usage metering."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

import pytest

API_DIR = Path(__file__).resolve().parents[1] / "services" / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from mcp_api.entitlements import (  # noqa: E402
    EntitlementError,
    InMemoryUsageLedger,
    entitlement_for_plan,
)


def test_plan_capabilities_and_expiry() -> None:
    now = datetime.now(timezone.utc)
    sample = entitlement_for_plan("acct-1", "hosted_sample", period_start=now - timedelta(days=1))
    sample.require_scan_kind("sample")
    with pytest.raises(EntitlementError):
        sample.require_scan_kind("github", is_private_github=False)
    with pytest.raises(EntitlementError):
        sample.require_gap_finder()

    pro = entitlement_for_plan(
        "acct-2",
        "pro",
        period_start=now - timedelta(days=1),
        period_end=now + timedelta(days=30),
        provider="manual",
    )
    pro.require_scan_kind("github", is_private_github=True)
    pro.require_gap_finder()

    expired = entitlement_for_plan(
        "acct-3",
        "pro",
        period_start=now - timedelta(days=31),
        period_end=now - timedelta(days=1),
    )
    with pytest.raises(EntitlementError) as exc:
        expired.require_scan_kind("sample")
    assert exc.value.code == "subscription_inactive"


def test_atomic_reserve_settle_release_and_concurrency() -> None:
    now = datetime.now(timezone.utc)
    ledger = InMemoryUsageLedger()
    ledger.set_entitlement(
        entitlement_for_plan("acct-1", "free", period_start=now - timedelta(hours=1))
    )  # max_scans_per_day = 5

    def try_reserve(_: int) -> bool:
        try:
            ledger.reserve_scan("acct-1", kind="sample", now=now)
            return True
        except EntitlementError:
            return False

    with ThreadPoolExecutor(max_workers=10) as pool:
        outcomes = list(pool.map(try_reserve, range(20)))
    assert sum(outcomes) == 5
    assert ledger.used_today("acct-1", now=now) == 5

    # Idempotent release frees quota; settle commits quota.
    r1 = ledger.reserve_scan("acct-2", kind="sample", now=now) if False else None
    del r1
    ledger.set_entitlement(
        entitlement_for_plan("acct-2", "free", period_start=now - timedelta(hours=1))
    )
    res_cancel = ledger.reserve_scan("acct-2", kind="sample", now=now)
    ledger.release(res_cancel.id)
    ledger.release(res_cancel.id)  # idempotent
    assert ledger.used_today("acct-2", now=now) == 0

    res_done = ledger.reserve_scan("acct-2", kind="sample", now=now)
    ledger.settle(res_done.id, settled_amount=1)
    ledger.settle(res_done.id, settled_amount=1)  # idempotent
    assert ledger.used_today("acct-2", now=now) == 1
    with pytest.raises(EntitlementError):
        ledger.release(res_done.id)
