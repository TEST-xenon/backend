"""Temporarily route the shared Supabase OAuth consent page to test Pages.

Reads a scoped Management API token from an ignored file. Never prints the
token or the full Auth config, which may contain provider secrets.
"""

from pathlib import Path
import sys

import httpx


REF = "umbcevvtuwgmmwvpoeiw"
URL = f"https://api.supabase.com/v1/projects/{REF}/config/auth"
TEST_SITE = "https://encrypp-test.pages.dev"
TEST_CALLBACK = TEST_SITE + "/auth/callback"
PROD_CALLBACK = "https://encrypp.com/auth/callback"
TOKEN_FILE = Path(__file__).resolve().parents[1] / "secrets" / "supabase_management_token"

if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] != "--apply"):
    raise SystemExit("usage: configure-supabase-test-auth.py [--apply]")
if not TOKEN_FILE.is_file():
    raise SystemExit(f"Missing scoped token file: {TOKEN_FILE}")

token = TOKEN_FILE.read_text(encoding="ascii").strip()
with httpx.Client(timeout=20, headers={"Authorization": f"Bearer {token}"}) as client:
    response = client.get(URL)
    if response.status_code != 200:
        raise SystemExit(f"Supabase Auth config read failed: HTTP {response.status_code}")
    current = response.json()
    if current.get("oauth_server_enabled") is not True:
        raise SystemExit("Supabase OAuth Server is not enabled")
    if current.get("oauth_server_authorization_path") != "/oauth/consent":
        raise SystemExit("Unexpected OAuth authorization path; inspect the project first")
    allow = [part.strip() for part in (current.get("uri_allow_list") or "").split(",") if part.strip()]
    for callback in (PROD_CALLBACK, TEST_CALLBACK):
        if callback not in allow:
            allow.append(callback)
    print("current_site_url:", current.get("site_url"))
    print("planned_site_url:", TEST_SITE)
    print("planned_redirect_urls:", ", ".join(allow))
    print("google_enabled:", current.get("external_google_enabled"))
    print("github_enabled:", current.get("external_github_enabled"))
    if len(sys.argv) == 2:
        updated = client.patch(URL, json={"site_url": TEST_SITE, "uri_allow_list": ",".join(allow)})
        if updated.status_code not in (200, 204):
            raise SystemExit(f"Supabase Auth config update failed: HTTP {updated.status_code}")
        print("test Auth URL settings updated")
