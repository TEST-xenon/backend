"""Lightweight bounded PostgreSQL connection pool built on stdlib Queue + psycopg.

Avoids per-request TCP + SCRAM handshakes under concurrent load while bounding
open connections per container without introducing external pool dependencies.
"""
from __future__ import annotations

from contextlib import contextmanager
import queue
import threading
from typing import Any, Callable, Iterator


class PooledConnectionProxy:
    """Delegate connection attributes cleanly while returning to the pool on exit."""

    def __init__(self, conn: Any, pool: "PostgresConnectionPool") -> None:
        self._conn = conn
        self._pool = pool
        self._released = False

    def __getattr__(self, item: str) -> Any:
        return getattr(self._conn, item)

    def __enter__(self) -> "PooledConnectionProxy":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.close(had_error=exc_type is not None)
        return False

    def close(self, *, had_error: bool = False) -> None:
        if self._released:
            return
        self._released = True
        self._pool._release(self._conn, had_error=had_error)


class PostgresConnectionPool:
    """Thread-safe LIFO pool for psycopg connections."""

    def __init__(
        self,
        factory: Callable[[], Any],
        *,
        max_size: int = 24,
        acquire_timeout: float = 5.0,
    ) -> None:
        self._factory = factory
        self._max_size = max(1, int(max_size))
        self._acquire_timeout = max(0.1, float(acquire_timeout))
        self._idle: queue.LifoQueue[Any] = queue.LifoQueue()
        self._sem = threading.BoundedSemaphore(self._max_size)
        self._lock = threading.Lock()
        self._in_use = 0
        self._timeouts = 0
        self._created = 0
        self._closed = False

    def acquire(self) -> PooledConnectionProxy:
        if not self._sem.acquire(timeout=self._acquire_timeout):
            with self._lock:
                self._timeouts += 1
            raise TimeoutError("Timed out waiting for PostgreSQL connection from pool")
        conn = None
        try:
            while True:
                try:
                    candidate = self._idle.get_nowait()
                except queue.Empty:
                    break
                if getattr(candidate, "closed", False) or getattr(candidate, "broken", False):
                    self._discard_quietly(candidate)
                    continue
                conn = candidate
                break
            if conn is None:
                conn = self._factory()
                with self._lock:
                    self._created += 1
            with self._lock:
                self._in_use += 1
            return PooledConnectionProxy(conn, self)
        except Exception:
            if conn is not None:
                self._discard_quietly(conn)
            self._sem.release()
            raise

    @contextmanager
    def connection(self) -> Iterator[Any]:
        proxy = self.acquire()
        try:
            yield proxy
        except Exception:
            proxy.close(had_error=True)
            raise
        else:
            proxy.close(had_error=False)

    def _release(self, conn: Any, *, had_error: bool) -> None:
        try:
            if self._closed or getattr(conn, "closed", False) or getattr(conn, "broken", False):
                self._discard_quietly(conn)
                return
            try:
                if had_error:
                    conn.rollback()
                else:
                    conn.commit()
            except Exception:
                self._discard_quietly(conn)
                return
            try:
                self._idle.put_nowait(conn)
            except queue.Full:
                self._discard_quietly(conn)
        finally:
            with self._lock:
                self._in_use = max(0, self._in_use - 1)
            self._sem.release()

    @staticmethod
    def _discard_quietly(conn: Any) -> None:
        try:
            conn.close()
        except Exception:
            pass

    def close_all(self) -> None:
        with self._lock:
            self._closed = True
        while True:
            try:
                conn = self._idle.get_nowait()
            except queue.Empty:
                break
            self._discard_quietly(conn)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "max": self._max_size,
                "in_use": self._in_use,
                "idle": self._idle.qsize(),
                "created_total": self._created,
                "timeouts_total": self._timeouts,
            }
