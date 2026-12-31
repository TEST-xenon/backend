"""Simulate a stopped API during a sample scan and check one restart retry."""
from pathlib import Path
from time import sleep
import json
import os
import subprocess

import httpx

root = Path(__file__).resolve().parents[1]
docker_bin = Path(r"C:\Users\Sarvapriya Harsh\AppData\Local\Programs\DockerDesktop\resources\bin")
env = os.environ.copy()
env["DOCKER_CONFIG"] = str(root / ".docker-local")
base = "http://127.0.0.1:8090"
key = (root / "secrets" / "local_api_key").read_text(encoding="ascii").strip()
with httpx.Client(timeout=30) as client:
    account = client.get(base + "/account", headers={"Authorization": "Bearer " + key})
    account.raise_for_status()
    who = account.json()["id"]
    sql = ("INSERT INTO mcp.scans(account_id,kind,target,status,attempts) "
           f"VALUES ('{who}','sample','sample:python','analyzing',1) RETURNING id")
    inserted = subprocess.run([str(docker_bin / "docker.exe"), "exec", "encrypp-mcp-dev-db-1",
                               "psql", "-U", "postgres", "-d", "mcp", "-Atc", sql],
                              env=env, capture_output=True, text=True, check=True)
    scan_id = inserted.stdout.strip().splitlines()[0]
    subprocess.run([str(docker_bin / "docker-compose.exe"), "-f", "compose.yml",
                    "restart", "api"], cwd=root, env=env, capture_output=True, text=True, check=True)
    headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json",
               "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
               "MCP-Method": "tools/call"}

    def tool(name, arguments):
        params = {"name": name, "arguments": arguments,
                  "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {}}}
        for _ in range(10):
            try:
                response = client.post(base + "/api/mcp", headers=headers | {"MCP-Name": name},
                                       json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
                response.raise_for_status()
                result = response.json()["result"]
                return result.get("structuredContent") or json.loads(result["content"][0]["text"])
            except (httpx.HTTPError, KeyError):
                sleep(1)
        raise RuntimeError("API did not restart")

    for _ in range(20):
        state = tool("get_scan", {"scan_id": scan_id, "wait_seconds": 5})
        if state["status"] in ("done", "failed"):
            break
    assert state["status"] == "done", state
    assert tool("delete_scan", {"scan_id": scan_id})["deleted"]
print("interrupted scan row retried once after API restart")
