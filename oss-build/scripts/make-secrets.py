"""Create the secret files in backend/oss-build/secrets/ that can be generated. Never overwrites a file that exists.

Generated: database passwords and the GitHub webhook secret. Left EMPTY on purpose, you fill them in:
github_token (a fine-grained, read-only token for the private repository), signing_primary (the primary signing key,
PKCS#8 PEM or 64 hex characters; only the signer container mounts it), cloudflare_api_token, public_repo_key (an SSH key
with push access to the public repository) and the two Discord webhooks (an empty Discord file means "not set"). Nothing is printed except file names."""
import secrets
import stat
from pathlib import Path

DIR = Path(__file__).resolve().parent.parent / "secrets"
GENERATED = ["postgres_password", "db_gateway_password", "db_build_password", "github_webhook_secret", "signer_admin_secret"]
YOURS = ["github_token", "discord_releases_webhook", "discord_alerts_webhook", "signing_primary", "cloudflare_api_token", "public_repo_key"]

DIR.mkdir(exist_ok=True)
for name in GENERATED + YOURS:
    path = DIR / name
    if path.exists():
        print("kept   ", name)
        continue
    path.write_bytes(((secrets.token_urlsafe(32) if name in GENERATED else "") + "\n").encode())   # LF only, also on Windows
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    print("created", name, "(generated)" if name in GENERATED else "(empty: fill it in)")
