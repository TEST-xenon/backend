"""Provider-independent subscription entitlements and atomic usage metering.

Supports both a thread-safe in-memory ledger (for fast deterministic unit and
concurrency tests) and a Postgres-backed ledger using transactional row locks.
Client requests never supply their own tier or quota.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import threading
from typing import Any
from uuid import UUID, uuid4


class EntitlementError(Exception):
    """Raised when an entitlement check or quota reservation fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class Entitlement:
    """Server-side entitlement record independent of any billing provider."""

    account_id: str
    plan_code: str
    status: str  # "active" | "past_due" | "canceled" | "expired"
    max_scans_per_day: int
    max_concurrent_scans: int
    max_queued_scans: int
    max_repo_mb: int
    max_scan_seconds: int
    allow_github_public: bool
    allow_github_private: bool
    allow_gap_finder: bool
    period_start: datetime
    period_end: datetime | None = None
    provider: str | None = None
    external_ref: str | None = None

    def is_active(self, now: datetime | None = None) -> bool:
        if self.status != "active":
            return False
        current = now or datetime.now(timezone.utc)
        if self.period_end is not None and current >= self.period_end:
            return False
        return current >= self.period_start

    def require_active(self, now: datetime | None = None) -> None:
        if not self.is_active(now=now):
            raise EntitlementError("subscription_inactive", "Account subscription is not active.")

    def require_scan_kind(self, kind: str, *, is_private_github: bool = False) -> None:
        self.require_active()
        if kind == "sample":
            return
        if kind == "github":
            if is_private_github and not self.allow_github_private:
                raise EntitlementError(
                    "entitlement_required",
                    "Current plan does not include private GitHub repository scans.",
                )
            if not is_private_github and not self.allow_github_public:
                raise EntitlementError(
                    "entitlement_required",
                    "Current plan does not include hosted GitHub repository scans.",
                )
            return
        if kind == "report":
            return
        raise EntitlementError("invalid_input", "Unsupported scan kind.")

    def require_gap_finder(self) -> None:
        self.require_active()
        if not self.allow_gap_finder:
            raise EntitlementError(
                "entitlement_required",
                "Current plan does not include the private gap finder.",
            )


PLAN_DEFAULTS: dict[str, dict[str, Any]] = {
    "hosted_sample": {
        "max_scans_per_day": 20,
        "max_concurrent_scans": 1,
        "max_queued_scans": 2,
        "max_repo_mb": 250,
        "max_scan_seconds": 600,
        "allow_github_public": False,
        "allow_github_private": False,
        "allow_gap_finder": False,
    },
    "free": {
        "max_scans_per_day": 5,
        "max_concurrent_scans": 1,
        "max_queued_scans": 1,
        "max_repo_mb": 100,
        "max_scan_seconds": 300,
        "allow_github_public": False,
        "allow_github_private": False,
        "allow_gap_finder": False,
    },
    "pro": {
        "max_scans_per_day": 50,
        "max_concurrent_scans": 2,
        "max_queued_scans": 5,
        "max_repo_mb": 500,
        "max_scan_seconds": 600,
        "allow_github_public": True,
        "allow_github_private": True,
        "allow_gap_finder": True,
    },
    "team": {
        "max_scans_per_day": 200,
        "max_concurrent_scans": 4,
        "max_queued_scans": 10,
        "max_repo_mb": 1024,
        "max_scan_seconds": 900,
        "allow_github_public": True,
        "allow_github_private": True,
        "allow_gap_finder": True,
    },
}


def entitlement_for_plan(
    account_id: str,
    plan_code: str,
    *,
    status: str = "active",
    period_start: datetime | None = None,
    period_end: datetime | None = None,
    provider: str | None = None,
    external_ref: str | None = None,
) -> Entitlement:
    """Construct a server-side Entitlement from canonical plan defaults."""
    if plan_code not in PLAN_DEFAULTS:
        raise ValueError(f"Unknown plan_code: {plan_code}")
    limits = PLAN_DEFAULTS[plan_code]
    return Entitlement(
        account_id=account_id,
        plan_code=plan_code,
        status=status,
        period_start=period_start or datetime.now(timezone.utc),
        period_end=period_end,
        provider=provider,
        external_ref=external_ref,
        **limits,
    )


@dataclass
class UsageReservation:
    """Tracks one atomic metered reservation through settle or release."""

    id: str
    account_id: str
    metric: str  # "scan_count" | "compute_seconds"
    reserved_amount: int
    status: str  # "reserved" | "settled" | "released" | "expired"
    created_at: datetime
    settled_amount: int | None = None
    scan_id: str | None = None


class InMemoryUsageLedger:
    """Thread-safe atomic reserve / settle / release ledger for tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entitlements: dict[str, Entitlement] = {}
        self._reservations: dict[str, UsageReservation] = {}

    def set_entitlement(self, entitlement: Entitlement) -> None:
        with self._lock:
            self._entitlements[entitlement.account_id] = entitlement

    def get_entitlement(self, account_id: str) -> Entitlement | None:
        with self._lock:
            return self._entitlements.get(account_id)

    def reserve_scan(
        self,
        account_id: str,
        *,
        kind: str,
        is_private_github: bool = False,
        amount: int = 1,
        scan_id: str | None = None,
        now: datetime | None = None,
    ) -> UsageReservation:
        if amount <= 0:
            raise ValueError("amount must be positive")
        current = now or datetime.now(timezone.utc)
        day_start = current.replace(hour=0, minute=0, second=0, microsecond=0)
        with self._lock:
            ent = self._entitlements.get(account_id)
            if ent is None:
                raise EntitlementError("subscription_missing", "No entitlement configured for account.")
            ent.require_scan_kind(kind, is_private_github=is_private_github)
            ent.require_active(now=current)

            used_today = sum(
                (r.settled_amount if r.status == "settled" and r.settled_amount is not None else r.reserved_amount)
                for r in self._reservations.values()
                if r.account_id == account_id
                and r.metric == "scan_count"
                and r.status in {"reserved", "settled"}
                and r.created_at >= day_start
            )
            if used_today + amount > ent.max_scans_per_day:
                raise EntitlementError("rate_limited", "Daily scan quota exceeded.")

            reservation = UsageReservation(
                id=str(uuid4()),
                account_id=account_id,
                metric="scan_count",
                reserved_amount=amount,
                status="reserved",
                created_at=current,
                scan_id=scan_id,
            )
            self._reservations[reservation.id] = reservation
            return UsageReservation(**reservation.__dict__)

    def settle(self, reservation_id: str, *, settled_amount: int | None = None) -> UsageReservation:
        with self._lock:
            res = self._reservations.get(reservation_id)
            if res is None:
                raise EntitlementError("not_found", "Usage reservation not found.")
            if res.status == "settled":
                return UsageReservation(**res.__dict__)
            if res.status != "reserved":
                raise EntitlementError("invalid_state", f"Cannot settle reservation in state '{res.status}'.")
            final_amount = res.reserved_amount if settled_amount is None else settled_amount
            if final_amount < 0 or final_amount > res.reserved_amount:
                raise ValueError("settled_amount must be between 0 and reserved_amount")
            res.status = "settled"
            res.settled_amount = final_amount
            return UsageReservation(**res.__dict__)

    def release(self, reservation_id: str) -> UsageReservation:
        with self._lock:
            res = self._reservations.get(reservation_id)
            if res is None:
                raise EntitlementError("not_found", "Usage reservation not found.")
            if res.status == "released":
                return UsageReservation(**res.__dict__)
            if res.status != "reserved":
                raise EntitlementError("invalid_state", f"Cannot release reservation in state '{res.status}'.")
            res.status = "released"
            res.settled_amount = 0
            return UsageReservation(**res.__dict__)

    def used_today(self, account_id: str, *, now: datetime | None = None) -> int:
        current = now or datetime.now(timezone.utc)
        day_start = current.replace(hour=0, minute=0, second=0, microsecond=0)
        with self._lock:
            return sum(
                (r.settled_amount if r.status == "settled" and r.settled_amount is not None else r.reserved_amount)
                for r in self._reservations.values()
                if r.account_id == account_id
                and r.metric == "scan_count"
                and r.status in {"reserved", "settled"}
                and r.created_at >= day_start
            )


class PostgresUsageLedger:
    """Transactional Postgres-backed entitlement check and reservation ledger."""

    @staticmethod
    def reserve_scan(
        conn,
        *,
        account_id: UUID,
        kind: str,
        is_private_github: bool = False,
        amount: int = 1,
        scan_id: UUID | None = None,
    ) -> dict[str, Any]:
        # Lock the account row so concurrent reserve requests serialize per account.
        conn.execute("SELECT id FROM mcp.accounts WHERE id=%s FOR UPDATE", (account_id,))
        row = conn.execute("SELECT * FROM mcp.entitlements WHERE account_id=%s", (account_id,)).fetchone()
        if row is None:
            raise EntitlementError("subscription_missing", "No entitlement configured for account.")
        ent = Entitlement(
            account_id=str(row["account_id"]),
            plan_code=row["plan_code"],
            status=row["status"],
            max_scans_per_day=row["max_scans_per_day"],
            max_concurrent_scans=row["max_concurrent_scans"],
            max_queued_scans=row["max_queued_scans"],
            max_repo_mb=row["max_repo_mb"],
            max_scan_seconds=row["max_scan_seconds"],
            allow_github_public=row["allow_github_public"],
            allow_github_private=row["allow_github_private"],
            allow_gap_finder=row["allow_gap_finder"],
            period_start=row["period_start"],
            period_end=row["period_end"],
            provider=row["provider"],
            external_ref=row["external_ref"],
        )
        ent.require_scan_kind(kind, is_private_github=is_private_github)
        used_row = conn.execute(
            """SELECT coalesce(sum(
                   CASE WHEN status='settled' THEN coalesce(settled_amount, reserved_amount)
                        ELSE reserved_amount END
               ), 0) AS used
               FROM mcp.usage_reservations
               WHERE account_id=%s
                 AND metric='scan_count'
                 AND status IN ('reserved', 'settled')
                 AND created_at >= date_trunc('day', now())""",
            (account_id,),
        ).fetchone()
        used = int(used_row["used"])
        if used + amount > ent.max_scans_per_day:
            raise EntitlementError("rate_limited", "Daily scan quota exceeded.")
        res_row = conn.execute(
            """INSERT INTO mcp.usage_reservations (account_id, scan_id, metric, reserved_amount, status)
               VALUES (%s, %s, 'scan_count', %s, 'reserved')
               RETURNING id, account_id, scan_id, metric, reserved_amount, status, created_at""",
            (account_id, scan_id, amount),
        ).fetchone()
        return dict(res_row)

    @staticmethod
    def settle(conn, *, reservation_id: UUID, settled_amount: int | None = None) -> None:
        conn.execute(
            """UPDATE mcp.usage_reservations
                  SET status='settled',
                      settled_amount=coalesce(%s, reserved_amount),
                      updated_at=now()
                WHERE id=%s AND status='reserved'""",
            (settled_amount, reservation_id),
        )

    @staticmethod
    def release(conn, *, reservation_id: UUID) -> None:
        conn.execute(
            """UPDATE mcp.usage_reservations
                  SET status='released',
                      settled_amount=0,
                      updated_at=now()
                WHERE id=%s AND status='reserved'""",
            (reservation_id,),
        )
