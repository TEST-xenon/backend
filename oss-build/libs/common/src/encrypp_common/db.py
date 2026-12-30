"""Database connection. Each service connects with its own least-privilege login."""

from __future__ import annotations

import psycopg
from psycopg.rows import dict_row

from .config import env, read_secret

CONNECT_TIMEOUT_SECONDS = 5


def connect(user: str, password_secret: str) -> psycopg.Connection:
    """Connect as `user`; the password is read from the named secret file. Autocommit: each statement stands alone."""
    return psycopg.connect(
        host=env("DB_HOST", "postgres"),
        port=int(env("DB_PORT", "5432")),
        dbname=env("DB_NAME", "encrypp"),
        user=user,
        password=read_secret(password_secret),
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        autocommit=True,
        row_factory=dict_row,
    )
