"""Tests for the fair bounded lease queue and concurrent workers."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import threading

import pytest

API_DIR = Path(__file__).resolve().parents[1] / "services" / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from mcp_api.db_pool import PostgresConnectionPool  # noqa: E402
from mcp_api.queue_store import InMemoryFairQueue  # noqa: E402


def test_fair_scheduling_and_per_account_concurrency_cap() -> None:
    t0 = datetime.now(timezone.utc)
    q = InMemoryFairQueue(max_total_pending=10, max_per_account_pending=5, max_per_account_active=1)

    j_a1 = q.enqueue(account_id="acct-a", kind="sample", target="sample:python", now=t0)
    j_a2 = q.enqueue(account_id="acct-a", kind="sample", target="sample:go", now=t0 + timedelta(seconds=1))
    j_b1 = q.enqueue(account_id="acct-b", kind="sample", target="sample:java", now=t0 + timedelta(seconds=2))

    # First worker gets A1.
    first = q.acquire_next(worker_id="w1", now=t0 + timedelta(seconds=3))
    assert first is not None and first.id == j_a1.id

    # Second worker MUST skip A2 (acct-a already active) and pick B1 fairly.
    second = q.acquire_next(worker_id="w2", now=t0 + timedelta(seconds=4))
    assert second is not None and second.id == j_b1.id

    # Third worker gets nothing until A or B finishes.
    assert q.acquire_next(worker_id="w3", now=t0 + timedelta(seconds=5)) is None

    assert q.complete(job_id=j_a1.id, worker_id="w1", now=t0 + timedelta(seconds=6))
    third = q.acquire_next(worker_id="w3", now=t0 + timedelta(seconds=7))
    assert third is not None and third.id == j_a2.id


def test_lease_heartbeat_expiry_retry_and_cancel() -> None:
    t0 = datetime.now(timezone.utc)
    q = InMemoryFairQueue(lease_seconds=30)

    job = q.enqueue(account_id="acct-1", kind="sample", target="sample:python", max_attempts=2, now=t0)
    acquired = q.acquire_next(worker_id="w1", now=t0)
    assert acquired is not None and acquired.attempts == 1

    # Heartbeat extends lease.
    assert q.heartbeat(job_id=job.id, worker_id="w1", now=t0 + timedelta(seconds=20))
    assert q.reap_expired_leases(now=t0 + timedelta(seconds=45)) == 0

    # Once lease expires, job returns to queued for retry.
    assert q.reap_expired_leases(now=t0 + timedelta(seconds=51)) == 1
    assert q.get(job.id).status == "queued"

    # Second attempt expires and fails permanently.
    reacquired = q.acquire_next(worker_id="w2", now=t0 + timedelta(seconds=52))
    assert reacquired is not None and reacquired.attempts == 2
    assert q.reap_expired_leases(now=t0 + timedelta(seconds=90)) == 1
    assert q.get(job.id).status == "failed"
    assert q.get(job.id).error_code == "lease_expired"

    # Cancel while queued cancels immediately; cancel while running is cooperative.
    queued_job = q.enqueue(account_id="acct-2", kind="sample", target="sample:go", now=t0)
    assert q.request_cancel(job_id=queued_job.id, account_id="acct-other", now=t0) == "not_found"
    assert q.request_cancel(job_id=queued_job.id, account_id="acct-2", now=t0) == "canceled"

    running_job = q.enqueue(account_id="acct-2", kind="sample", target="sample:java", now=t0)
    q.acquire_next(worker_id="w3", now=t0)
    assert q.request_cancel(job_id=running_job.id, account_id="acct-2", now=t0) == "canceling"
    assert q.heartbeat(job_id=running_job.id, worker_id="w3", now=t0) is False
    assert q.complete(job_id=running_job.id, worker_id="w3", now=t0)
    assert q.get(running_job.id).status == "canceled"


def test_concurrent_workers_never_double_acquire_and_metrics_are_safe() -> None:
    q = InMemoryFairQueue(max_total_pending=50, max_per_account_pending=5, max_per_account_active=2)
    for i in range(12):
        q.enqueue(account_id=f"acct-{i}", kind="sample", target=f"sample:s{i}")

    seen_lock = threading.Lock()
    seen: list[str] = []

    def worker(wid: str) -> None:
        while True:
            job = q.acquire_next(worker_id=wid)
            if job is None:
                return
            with seen_lock:
                seen.append(job.id)
            assert q.mark_analyzing(job_id=job.id, worker_id=wid)
            assert q.complete(job_id=job.id, worker_id=wid)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(worker, ["w1", "w2", "w3", "w4"]))

    assert len(seen) == 12
    assert len(set(seen)) == 12
    snap = q.metrics_snapshot()
    assert snap["done"] == 12
    assert snap["queued"] == 0
    assert "acct-" not in str(snap)
    assert "sample:" not in str(snap)


def test_postgres_connection_pool_reuses_and_bounds_connections() -> None:
    created: list[object] = []

    class DummyConn:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.closed = False
            self.broken = False
            self.commits = 0
            self.rollbacks = 0

        def commit(self) -> None:
            self.commits += 1

        def rollback(self) -> None:
            self.rollbacks += 1

        def close(self) -> None:
            self.closed = True

    def factory() -> DummyConn:
        c = DummyConn(len(created))
        created.append(c)
        return c

    pool = PostgresConnectionPool(factory, max_size=2, acquire_timeout=0.2)
    with pool.connection() as c1:
        assert c1.idx == 0
    with pool.connection() as c2:
        assert c2.idx == 0
    assert created[0].commits == 2

    with pytest.raises(RuntimeError):
        with pool.connection() as c3:
            assert c3.idx == 0
            raise RuntimeError("boom")
    assert created[0].rollbacks == 1

    # Saturate pool max_size=2 and ensure third acquire times out cleanly.
    p1 = pool.acquire()
    p2 = pool.acquire()
    with pytest.raises(TimeoutError):
        pool.acquire()
    p1.close()
    p2.close()
    snap = pool.snapshot()
    assert snap["created_total"] == 2
    assert snap["timeouts_total"] == 1
    assert snap["in_use"] == 0
    pool.close_all()
    assert all(c.closed for c in created)

