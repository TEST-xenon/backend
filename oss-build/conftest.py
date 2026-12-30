"""Shared test fixtures: a real, throwaway Postgres (the `pgserver` package, no Docker needed) with the
project's own schema and grants applied, so tests exercise the real least-privilege roles."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import psycopg
import pytest
from psycopg.rows import dict_row

INIT = Path(__file__).parent / "db" / "init"


@dataclass
class Pg:
    host: str
    port: int

    def connect(self, user: str) -> psycopg.Connection:
        return psycopg.connect(host=self.host, port=self.port, dbname="postgres", user=user,
                               autocommit=True, row_factory=dict_row)


@pytest.fixture(scope="session")
def pg(tmp_path_factory):
    pgserver = pytest.importorskip("pgserver")
    server = pgserver.get_server(tmp_path_factory.mktemp("pg"))
    u = urlparse(server.get_uri())
    db = Pg(u.hostname, u.port)
    admin = db.connect("postgres")
    admin.execute((INIT / "10-schema.sql").read_text(encoding="utf-8"))
    admin.execute("CREATE ROLE gateway_app LOGIN")
    admin.execute("CREATE ROLE build_app LOGIN")
    admin.execute((INIT / "20-grants.sql").read_text(encoding="utf-8"))
    yield db
    admin.close()
    server.cleanup()


@pytest.fixture
def clean(pg):
    """Empty tables before a test; returns an admin connection for assertions."""
    admin = pg.connect("postgres")
    admin.execute("TRUNCATE webhook_deliveries, run_steps, release_requests, scheduler_state RESTART IDENTITY CASCADE")
    yield admin
    admin.close()
