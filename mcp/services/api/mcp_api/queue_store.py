"""Fair, bounded, lease-based scan queue backed by Postgres (or in-memory for tests).

Avoids Redis, Celery, and Kubernetes by using Postgres transactions with
``FOR UPDATE SKIP LOCKED``, per-account concurrency limits, deficit-fair
scheduling, worker heartbeats, lease expiration recovery, cooperative
cancellation, and privacy-safe operational metrics.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import threading
from typing import Any
from uuid import UUID, uuid4
import zlib


ACTIVE_STATUSES = ("fetching", "analyzing")
QUEUEABLE_STATUSES = ("queued", *ACTIVE_STATUSES)
GLOBAL_HOSTED_ADMISSION_LOCK_KEY = 742001
ACCOUNT_HOSTED_ADMISSION_LOCK_NS = 742002
ACCOUNT_DESKTOP_ADMISSION_LOCK_NS = 742003


def _account_lock_id(account_id: UUID | str) -> int:
    # Deterministic signed 32-bit int matching across Postgres and Python processes.
    raw = zlib.crc32(str(account_id).encode("ascii"))
    return raw - 0x100000000 if raw >= 0x80000000 else raw


@dataclass
class QueueJob:
    id: str
    account_id: str
    kind: str
    target: str
    status: str = "queued"
    priority: int = 0
    attempts: int = 0
    max_attempts: int = 2
    lease_owner: str | None = None
    lease_expires_at: datetime | None = None
    heartbeat_at: datetime | None = None
    cancel_requested_at: datetime | None = None
    error_code: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: datetime | None = None
    finished_at: datetime | None = None


class InMemoryFairQueue:
    """Thread-safe fair bounded queue mirroring PostgresFairQueue semantics."""

    def __init__(
        self,
        *,
        max_total_pending: int = 20,
        max_per_account_pending: int = 2,
        max_per_account_active: int = 1,
        lease_seconds: int = 60,
    ) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, QueueJob] = {}
        self.max_total_pending = max_total_pending
        self.max_per_account_pending = max_per_account_pending
        self.max_per_account_active = max_per_account_active
        self.lease_seconds = lease_seconds

    def enqueue(
        self,
        *,
        account_id: str,
        kind: str,
        target: str,
        priority: int = 0,
        max_attempts: int = 2,
        now: datetime | None = None,
    ) -> QueueJob:
        current = now or datetime.now(timezone.utc)
        with self._lock:
            pending_total = sum(1 for j in self._jobs.values() if j.status in QUEUEABLE_STATUSES)
            if pending_total >= self.max_total_pending:
                raise RuntimeError("queue_full")
            pending_account = sum(
                1 for j in self._jobs.values() if j.account_id == account_id and j.status in QUEUEABLE_STATUSES
            )
            if pending_account >= self.max_per_account_pending:
                raise RuntimeError("account_queue_full")
            job = QueueJob(
                id=str(uuid4()),
                account_id=account_id,
                kind=kind,
                target=target,
                priority=priority,
                max_attempts=max_attempts,
                created_at=current,
            )
            self._jobs[job.id] = job
            return QueueJob(**job.__dict__)

    def acquire_next(self, *, worker_id: str, now: datetime | None = None) -> QueueJob | None:
        current = now or datetime.now(timezone.utc)
        with self._lock:
            active_by_account = Counter(
                j.account_id for j in self._jobs.values() if j.status in ACTIVE_STATUSES
            )
            candidates = [
                j
                for j in self._jobs.values()
                if j.status == "queued"
                and j.cancel_requested_at is None
                and active_by_account[j.account_id] < self.max_per_account_active
            ]
            if not candidates:
                return None
            # Fair ordering: fewest active jobs for account first, then higher priority, then FIFO.
            candidates.sort(key=lambda j: (active_by_account[j.account_id], -j.priority, j.created_at))
            chosen = candidates[0]
            chosen.status = "fetching"
            chosen.attempts += 1
            chosen.lease_owner = worker_id
            chosen.started_at = chosen.started_at or current
            chosen.heartbeat_at = current
            chosen.lease_expires_at = current + timedelta(seconds=self.lease_seconds)
            return QueueJob(**chosen.__dict__)

    def heartbeat(self, *, job_id: str, worker_id: str, now: datetime | None = None) -> bool:
        current = now or datetime.now(timezone.utc)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.lease_owner != worker_id or job.status not in ACTIVE_STATUSES:
                return False
            job.heartbeat_at = current
            job.lease_expires_at = current + timedelta(seconds=self.lease_seconds)
            return job.cancel_requested_at is None

    def mark_analyzing(self, *, job_id: str, worker_id: str, now: datetime | None = None) -> bool:
        current = now or datetime.now(timezone.utc)
        with self._lock:
            job = self._jobs.get(job_id)
            if (
                job is None
                or job.lease_owner != worker_id
                or job.status != "fetching"
                or job.cancel_requested_at is not None
            ):
                return False
            job.status = "analyzing"
            job.heartbeat_at = current
            job.lease_expires_at = current + timedelta(seconds=self.lease_seconds)
            return True

    def complete(self, *, job_id: str, worker_id: str, now: datetime | None = None) -> bool:
        current = now or datetime.now(timezone.utc)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.lease_owner != worker_id or job.status not in ACTIVE_STATUSES:
                return False
            if job.cancel_requested_at is not None:
                job.status = "canceled"
                job.error_code = "canceled"
            else:
                job.status = "done"
                job.error_code = None
            job.lease_owner = None
            job.lease_expires_at = None
            job.finished_at = current
            return True

    def fail(
        self,
        *,
        job_id: str,
        worker_id: str,
        error_code: str,
        retryable: bool = False,
        now: datetime | None = None,
    ) -> bool:
        current = now or datetime.now(timezone.utc)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.lease_owner != worker_id or job.status not in ACTIVE_STATUSES:
                return False
            job.lease_owner = None
            job.lease_expires_at = None
            if job.cancel_requested_at is not None:
                job.status = "canceled"
                job.error_code = "canceled"
                job.finished_at = current
            elif retryable and job.attempts < job.max_attempts:
                job.status = "queued"
                job.error_code = None
            else:
                job.status = "failed"
                job.error_code = error_code
                job.finished_at = current
            return True

    def request_cancel(self, *, job_id: str, account_id: str, now: datetime | None = None) -> str:
        current = now or datetime.now(timezone.utc)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.account_id != account_id or job.status == "deleted":
                return "not_found"
            if job.status in {"done", "failed", "canceled"}:
                return job.status
            job.cancel_requested_at = current
            if job.status == "queued":
                job.status = "canceled"
                job.error_code = "canceled"
                job.finished_at = current
                return "canceled"
            return "canceling"

    def reap_expired_leases(self, *, now: datetime | None = None) -> int:
        current = now or datetime.now(timezone.utc)
        reaped = 0
        with self._lock:
            for job in self._jobs.values():
                if (
                    job.status in ACTIVE_STATUSES
                    and job.lease_expires_at is not None
                    and job.lease_expires_at < current
                ):
                    reaped += 1
                    job.lease_owner = None
                    job.lease_expires_at = None
                    job.heartbeat_at = None
                    if job.cancel_requested_at is not None:
                        job.status = "canceled"
                        job.error_code = "canceled"
                        job.finished_at = current
                    elif job.attempts < job.max_attempts:
                        job.status = "queued"
                        job.error_code = None
                    else:
                        job.status = "failed"
                        job.error_code = "lease_expired"
                        job.finished_at = current
        return reaped

    def get(self, job_id: str) -> QueueJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return QueueJob(**job.__dict__) if job else None

    def metrics_snapshot(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Privacy-safe operational metrics (no code, URLs, accounts, or tokens)."""
        current = now or datetime.now(timezone.utc)
        with self._lock:
            counts = Counter(j.status for j in self._jobs.values())
            queued_ages = [
                max(0.0, (current - j.created_at).total_seconds())
                for j in self._jobs.values()
                if j.status == "queued"
            ]
            expired = sum(
                1
                for j in self._jobs.values()
                if j.status in ACTIVE_STATUSES
                and j.lease_expires_at is not None
                and j.lease_expires_at < current
            )
            return {
                "queued": counts["queued"],
                "fetching": counts["fetching"],
                "analyzing": counts["analyzing"],
                "done": counts["done"],
                "failed": counts["failed"],
                "canceled": counts["canceled"],
                "expired_leases": expired,
                "oldest_queued_seconds": round(max(queued_ages), 3) if queued_ages else 0.0,
            }


class PostgresFairQueue:
    """Postgres-backed fair bounded queue using FOR UPDATE SKIP LOCKED."""

    @staticmethod
    def admit_hosted_scan(
        conn,
        *,
        account_id: UUID,
        kind: str,
        target: str,
        commit_or_ref: str | None = None,
        installation_id: int | None = None,
        github_repo: str | None = None,
        reservation_id: UUID | None = None,
        max_daily_scans: int = 25,
        max_per_account_pending: int = 2,
        max_total_pending: int = 50,
    ) -> tuple[UUID | None, int, str | None]:
        """Atomically enforce daily, per-account, and global hosted scan limits.

        Acquires transaction-scoped Postgres advisory locks in strict consistent
        order (global lock -> per-account lock) so concurrent API workers/processes
        cannot over-admit past ``max_total_pending`` or ``max_per_account_pending``.
        Desktop local scans are excluded from all hosted limits here.
        """
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (GLOBAL_HOSTED_ADMISSION_LOCK_KEY,))
        conn.execute(
            "SELECT pg_advisory_xact_lock(%s, %s)",
            (ACCOUNT_HOSTED_ADMISSION_LOCK_NS, _account_lock_id(account_id)),
        )
        daily = conn.execute(
            """SELECT count(*) AS n FROM mcp.scans
                WHERE account_id=%s AND kind IN ('github', 'sample') AND created_at>=current_date""",
            (account_id,),
        ).fetchone()["n"]
        if daily >= max_daily_scans:
            return None, 0, "rate_limited"
        acct_pending = conn.execute(
            """SELECT count(*) AS n FROM mcp.scans
                WHERE account_id=%s AND kind <> 'desktop'
                  AND status IN ('queued','fetching','analyzing')""",
            (account_id,),
        ).fetchone()["n"]
        if acct_pending >= max_per_account_pending:
            return None, 0, "account_queue_full"
        total_pending = conn.execute(
            """SELECT count(*) AS n FROM mcp.scans
                WHERE kind <> 'desktop' AND status IN ('queued','fetching','analyzing')"""
        ).fetchone()["n"]
        if total_pending >= max_total_pending:
            return None, 0, "service_queue_full"
        if kind == "github":
            row = conn.execute(
                """INSERT INTO mcp.scans
                   (account_id, kind, target, commit, installation_id, github_repo, reservation_id)
                   VALUES (%s, 'github', %s, %s, %s, %s, %s) RETURNING id""",
                (account_id, target, commit_or_ref, installation_id, github_repo, reservation_id),
            ).fetchone()
        else:
            row = conn.execute(
                """INSERT INTO mcp.scans (account_id, kind, target, reservation_id)
                   VALUES (%s, 'sample', %s, %s) RETURNING id""",
                (account_id, target, reservation_id),
            ).fetchone()
        position = conn.execute(
            "SELECT count(*) AS n FROM mcp.scans WHERE kind <> 'desktop' AND status='queued'"
        ).fetchone()["n"]
        return row["id"], int(position), None

    @staticmethod
    def admit_desktop_scan(
        conn,
        *,
        account_id: UUID,
        device_id: UUID,
        folder_id: str | None = None,
        job_type: str = "folder",
        target: str = "",
        commit_or_ref: str | None = None,
        installation_id: int | None = None,
        github_repo: str | None = None,
        max_per_account_pending: int = 2,
    ) -> tuple[UUID | None, str | None]:
        """Atomically enqueue a folder or GitHub device job without using cloud daily quota."""
        if job_type not in ("folder", "github"):
            raise ValueError("Invalid desktop job_type")
        if job_type == "folder" and not folder_id:
            raise ValueError("folder_id is required for folder jobs")
        if job_type == "github":
            folder_id = None
            if not target or not github_repo:
                raise ValueError("target and github_repo are required for github jobs")
        else:
            target = target or (folder_id or "")

        conn.execute(
            "SELECT pg_advisory_xact_lock(%s, %s)",
            (ACCOUNT_DESKTOP_ADMISSION_LOCK_NS, _account_lock_id(account_id)),
        )
        pending = conn.execute(
            """SELECT count(*) AS n FROM mcp.desktop_jobs j JOIN mcp.scans s ON s.id=j.scan_id
               WHERE s.account_id=%s AND s.status IN ('queued','analyzing')""",
            (account_id,),
        ).fetchone()["n"]
        if pending >= max_per_account_pending:
            return None, "account_queue_full"
        if job_type == "github":
            scan = conn.execute(
                """INSERT INTO mcp.scans
                   (account_id,kind,target,commit,installation_id,github_repo,status,max_attempts)
                   VALUES (%s,'desktop',%s,%s,%s,%s,'queued',1) RETURNING id""",
                (account_id, target, commit_or_ref, installation_id, github_repo),
            ).fetchone()
        else:
            scan = conn.execute(
                """INSERT INTO mcp.scans (account_id,kind,target,status,max_attempts)
                   VALUES (%s,'desktop',%s,'queued',1) RETURNING id""",
                (account_id, target),
            ).fetchone()
        conn.execute(
            "INSERT INTO mcp.desktop_jobs (scan_id,device_id,job_type,folder_id) VALUES (%s,%s,%s,%s)",
            (scan["id"], device_id, job_type, folder_id),
        )
        return scan["id"], None

    @staticmethod
    def acquire_next(
        conn,
        *,
        worker_id: str,
        lease_seconds: int = 60,
        max_per_account_active: int = 1,
    ) -> dict[str, Any] | None:
        row = conn.execute(
            """WITH active_counts AS (
                   SELECT account_id, count(*) AS active_n
                     FROM mcp.scans
                    WHERE kind <> 'desktop' AND status IN ('fetching', 'analyzing')
                    GROUP BY account_id
               )
               SELECT s.id, s.account_id, s.kind, s.target, s.attempts, s.max_attempts,
                      s.installation_id, s.github_repo, s.reservation_id
                 FROM mcp.scans s
            LEFT JOIN active_counts ac ON ac.account_id = s.account_id
                WHERE s.status = 'queued' AND s.kind <> 'desktop'
                  AND s.cancel_requested_at IS NULL
                  AND (s.next_retry_at IS NULL OR s.next_retry_at <= now())
                  AND coalesce(ac.active_n, 0) < %s
             ORDER BY coalesce(ac.active_n, 0) ASC, s.priority DESC, s.created_at ASC
                  FOR UPDATE OF s SKIP LOCKED
                LIMIT 1""",
            (max_per_account_active,),
        ).fetchone()
        if row is None:
            return None
        updated = conn.execute(
            """UPDATE mcp.scans
                  SET status='fetching',
                      attempts=attempts + 1,
                      lease_owner=%s,
                      started_at=coalesce(started_at, now()),
                      heartbeat_at=now(),
                      lease_expires_at=now() + make_interval(secs => %s)
                WHERE id=%s
            RETURNING *""",
            (worker_id, lease_seconds, row["id"]),
        ).fetchone()
        return dict(updated) if updated else None

    @staticmethod
    def heartbeat(conn, *, job_id: UUID, worker_id: str, lease_seconds: int = 60) -> bool:
        row = conn.execute(
            """UPDATE mcp.scans
                  SET heartbeat_at=now(),
                      lease_expires_at=now() + make_interval(secs => %s)
                WHERE id=%s
                  AND lease_owner=%s
                  AND status IN ('fetching', 'analyzing')
            RETURNING cancel_requested_at""",
            (lease_seconds, job_id, worker_id),
        ).fetchone()
        return bool(row is not None and row["cancel_requested_at"] is None)

    @staticmethod
    def request_cancel(conn, *, job_id: UUID, account_id: UUID) -> str:
        row = conn.execute(
            """SELECT status FROM mcp.scans
                WHERE id=%s AND account_id=%s AND status <> 'deleted'
                  FOR UPDATE""",
            (job_id, account_id),
        ).fetchone()
        if row is None:
            return "not_found"
        status = row["status"]
        if status in ("done", "failed", "canceled"):
            return status
        if status == "queued":
            conn.execute(
                """UPDATE mcp.scans
                      SET status='canceled',
                          error_code='canceled',
                          cancel_requested_at=now(),
                          finished_at=now()
                    WHERE id=%s""",
                (job_id,),
            )
            return "canceled"
        conn.execute(
            "UPDATE mcp.scans SET cancel_requested_at=now() WHERE id=%s",
            (job_id,),
        )
        return "canceling"

    @staticmethod
    def reap_expired_leases(conn) -> int:
        row = conn.execute("SELECT mcp.reap_expired_leases() AS n").fetchone()
        return int(row["n"]) if row else 0

    @staticmethod
    def metrics_snapshot(conn) -> dict[str, Any]:
        row = conn.execute(
            """SELECT
                   count(*) FILTER (WHERE status='queued') AS queued,
                   count(*) FILTER (WHERE status='fetching') AS fetching,
                   count(*) FILTER (WHERE status='analyzing') AS analyzing,
                   count(*) FILTER (WHERE status='done') AS done,
                   count(*) FILTER (WHERE status='failed') AS failed,
                   count(*) FILTER (WHERE status='canceled') AS canceled,
                   count(*) FILTER (WHERE status IN ('fetching','analyzing') AND lease_expires_at < now()) AS expired_leases,
                   coalesce(extract(epoch FROM (now() - min(created_at) FILTER (WHERE status='queued'))), 0) AS oldest_queued_seconds
               FROM mcp.scans"""
        ).fetchone()
        return {
            "queued": int(row["queued"]),
            "fetching": int(row["fetching"]),
            "analyzing": int(row["analyzing"]),
            "done": int(row["done"]),
            "failed": int(row["failed"]),
            "canceled": int(row["canceled"]),
            "expired_leases": int(row["expired_leases"]),
            "oldest_queued_seconds": round(float(row["oldest_queued_seconds"]), 3),
        }
