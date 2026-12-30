"""The build service's database access. It logs in as `build_app`."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

DAILY = "daily_check"


class BuildStore:
    def __init__(self, conn) -> None:
        self._c = conn

    def fail_interrupted(self) -> list[str]:
        """After a restart, a request left 'claimed' was interrupted somewhere unknown (maybe after the deploy). It is marked
        failed, not run again blindly; the daily retry or a person decides."""
        rows = self._c.execute("UPDATE release_requests SET status='failed', detail='interrupted by a restart', "
                               "updated_at=now() WHERE status='claimed' RETURNING tag").fetchall()
        return [r["tag"] for r in rows]

    def claim_next(self) -> dict | None:
        """Take the oldest waiting request; SKIP LOCKED keeps two workers from taking the same one."""
        return self._c.execute(
            "UPDATE release_requests SET status='claimed', attempts=attempts+1, updated_at=now() WHERE id = ("
            "SELECT id FROM release_requests WHERE status='requested' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1"
            ") RETURNING id, tag, sha, source").fetchone()

    def finish(self, request_id: int, status: str, detail: str) -> None:
        self._c.execute("UPDATE release_requests SET status=%s, detail=%s, updated_at=now() WHERE id=%s",
                        (status, detail[:500], request_id))

    def record_step(self, request_id: int, step: str, outcome: str, detail: str, started: datetime) -> None:
        self._c.execute("INSERT INTO run_steps (request_id, step, outcome, detail, started_at) "
                        "VALUES (%s, %s, %s, %s, %s)", (request_id, step, outcome, detail[:500], started))

    def known_tags(self) -> set[str]:
        return {r["tag"] for r in self._c.execute("SELECT tag FROM release_requests").fetchall()}

    def add_daily(self, tag: str) -> bool:
        return self._c.execute("INSERT INTO release_requests (tag, source) VALUES (%s, 'daily') "
                               "ON CONFLICT DO NOTHING", (tag,)).rowcount == 1

    def requeue_failed(self, max_attempts: int) -> int:
        """Retry failed requests, but only a few times: a release that keeps failing needs a person, not another run."""
        return self._c.execute("UPDATE release_requests SET status='requested', updated_at=now() "
                               "WHERE status='failed' AND attempts < %s AND checkout IS NULL", (max_attempts,)).rowcount

    def mark_deployed(self, request_id: int, checkout: str, detail: str) -> None:
        self._c.execute("UPDATE release_requests SET status='deployed', checkout=%s, detail=%s, updated_at=now() WHERE id=%s",
                        (checkout, detail[:500], request_id))

    def export_pending(self) -> list[dict]:
        """Releases that are live but whose public export has not happened (or failed)."""
        return self._c.execute("SELECT id, tag, checkout FROM release_requests WHERE status='deployed' "
                               "AND checkout IS NOT NULL ORDER BY id").fetchall()

    def daily_due(self, every: timedelta) -> bool:
        row = self._c.execute("SELECT last_run FROM scheduler_state WHERE name=%s", (DAILY,)).fetchone()
        return row is None or datetime.now(timezone.utc) - row["last_run"] >= every

    def daily_done(self) -> None:
        self._c.execute("INSERT INTO scheduler_state (name, last_run) VALUES (%s, now()) "
                        "ON CONFLICT (name) DO UPDATE SET last_run = now()", (DAILY,))
