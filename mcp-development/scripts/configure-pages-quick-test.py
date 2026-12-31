"""Bind a temporary guarded Quick Tunnel to the test Pages project."""

from pathlib import Path
from subprocess import run
from urllib.parse import urlparse
import shutil
import sys


if len(sys.argv) != 2:
    raise SystemExit("usage: configure-pages-quick-test.py https://<name>.trycloudflare.com")
origin = sys.argv[1]
parsed = urlparse(origin)
if parsed.scheme != "https" or not parsed.hostname or not parsed.hostname.endswith(".trycloudflare.com") or parsed.path or parsed.query or parsed.fragment:
    raise SystemExit("expected a bare HTTPS Quick Tunnel origin")
root = Path(__file__).resolve().parents[1]
project = root.parents[1] / "frontend" / "oss-download-host"
command = shutil.which("npx.cmd") or shutil.which("npx")
if not command:
    raise SystemExit("npx is not installed")
values = {
    "MCP_TEST_ACCESS_CLIENT_ID": (root / "secrets" / "pages_client_id").read_text(encoding="ascii").strip(),
    "MCP_TEST_ACCESS_CLIENT_SECRET": (root / "secrets" / "pages_client_secret").read_text(encoding="ascii").strip(),
    "MCP_TEST_UPSTREAM_ORIGIN": origin,
    "MCP_TEST_PROXY_ENABLED": "true",
}
for key, value in values.items():
    completed = run(
        [command, "--yes", "wrangler", "pages", "secret", "put", key, "--project-name", "encrypp-test"],
        input=value + "\n",
        text=True,
        cwd=project,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if completed.returncode:
        print(completed.stderr[-1000:])
        raise SystemExit(f"failed to set {key}")
    print(f"set {key} on encrypp-test")
