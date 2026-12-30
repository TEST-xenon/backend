"""One-shot invitation command, never loaded by the running API."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import os
import secrets
import sys

import psycopg


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] != "invite" or not 1 <= len(sys.argv[2]) <= 100:
        print("usage: admin.py invite <label>", file=sys.stderr)
        return 2
    code = secrets.token_urlsafe(24)
    password = Path("/run/secrets/db_admin_password").read_text(encoding="ascii").strip()
    with psycopg.connect(host=os.environ.get("DB_HOST", "db"), dbname=os.environ.get("DB_NAME", "mcp"),
                         user="admin_app", password=password) as conn:
        conn.execute("INSERT INTO mcp.invites(code_hash,label,expires_at) VALUES (%s,%s,%s)",
                     (sha256(code.encode()).hexdigest(), sys.argv[2], datetime.now(timezone.utc) + timedelta(days=7)))
    print(code)  # Only the invoking owner's terminal receives this disposable invitation.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
