"""Create disposable local database passwords without printing them."""
from pathlib import Path
import secrets
import os

root = Path(__file__).resolve().parents[1] / "secrets"
root.mkdir(mode=0o700 if os.name != "nt" else 0o777, exist_ok=True)
for name in (
    "db_postgres_password",
    "db_api_password",
    "db_admin_password",
    "research_db_postgres_password",
    "research_db_ingest_password",
    "research_ingest_token",
    "research_pseudonym_salt",
    "local_invite",
):
    path = root / name
    if not path.exists():
        path.write_text(secrets.token_hex(32), encoding="ascii")
        if os.name != "nt":
            path.chmod(0o600)
print("Local MCP throwaway database passwords are ready.")
