"""Exercise one-time invitations, isolation, revocation, host and origin checks."""
from pathlib import Path
import os
import subprocess
import json

import httpx

root = Path(__file__).resolve().parents[1]
docker = Path(r"C:\Users\Sarvapriya Harsh\AppData\Local\Programs\DockerDesktop\resources\bin\docker-compose.exe")
env = os.environ.copy()
env["DOCKER_CONFIG"] = str(root / ".docker-local")
result = subprocess.run([str(docker), "-f", "compose.yml", "--profile", "admin",
                         "run", "--rm", "admin", "python", "/app/admin.py", "invite", "isolation tester"], cwd=root, env=env,
                        text=True, capture_output=True)
if result.returncode:
    raise RuntimeError("One-shot admin container failed: " + result.stderr[-600:])
invite = result.stdout.strip().splitlines()[-1]
base = "http://127.0.0.1:8090"
with httpx.Client(timeout=30) as client:
    joined = client.post(base + "/join", json={"invite": invite, "terms": True, "content_consent": False})
    joined.raise_for_status()
    second_key = joined.json()["api_key"]
    assert client.post(base + "/join", json={"invite": invite, "terms": True}).status_code == 403
    first_key = (root / "secrets" / "local_api_key").read_text(encoding="ascii").strip()

    def tool(key: str, name: str, arguments: dict) -> dict:
        headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
                   "MCP-Method": "tools/call", "MCP-Name": name}
        params = {"name": name, "arguments": arguments,
                  "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {}}}
        response = client.post(base + "/api/mcp", headers=headers,
                               json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        response.raise_for_status()
        result = response.json()["result"]
        return result.get("structuredContent") or json.loads(result["content"][0]["text"])

    started = tool(first_key, "start_scan", {"target": "sample:python"})
    scan_id = started["scan_id"]
    for name in ("get_scan", "list_findings", "coverage_report", "delete_scan"):
        answer = tool(second_key, name, {"scan_id": scan_id})
        assert answer["error"]["code"] == "not_found", (name, answer)
    assert tool(first_key, "delete_scan", {"scan_id": scan_id})["deleted"]
    assert client.get(base + "/account", headers={"Authorization": "Bearer " + second_key}).status_code == 200
    assert client.get(base + "/account", headers={"Authorization": "Bearer " + second_key, "Host": "wrong.example"}).status_code == 403
    assert client.get(base + "/account", headers={"Authorization": "Bearer " + second_key, "Origin": "https://wrong.example"}).status_code == 403
    assert client.post(base + "/account/revoke-key", headers={"Authorization": "Bearer " + second_key}).status_code == 200
    assert client.get(base + "/account", headers={"Authorization": "Bearer " + second_key}).status_code == 401
print("invitation, account isolation, revocation, host and origin checks passed")
