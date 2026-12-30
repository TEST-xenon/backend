"""The gateway's database access. It logs in as `gateway_app`, which can only add rows."""

from __future__ import annotations

import psycopg


class PgStore:
    def __init__(self, connect) -> None:
        self._connect = connect          # a function returning a fresh connection

    def _insert(self, sql: str, params: tuple) -> bool:
        with self._connect() as conn:
            return conn.execute(sql, params).rowcount == 1

    def record_delivery(self, delivery_id: str, event: str) -> bool:
        return self._insert("INSERT INTO webhook_deliveries (delivery_id, event) VALUES (%s, %s) "
                            "ON CONFLICT DO NOTHING", (delivery_id, event))

    def add_request(self, tag: str, sha: str) -> bool:
        return self._insert("INSERT INTO release_requests (tag, sha, source) VALUES (%s, %s, 'webhook') "
                            "ON CONFLICT DO NOTHING", (tag, sha))


__all__ = ["PgStore", "psycopg"]
