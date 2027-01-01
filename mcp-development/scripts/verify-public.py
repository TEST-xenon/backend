"""Exercise an anonymous public GitHub scan through the local MCP HTTP server."""
from pathlib import Path
from time import sleep
import json
import sys

import httpx

root = Path(__file__).resolve().parents[1]
api_key = (root / "secrets" / "local_api_key").read_text(encoding="ascii").strip()
target = sys.argv[1] if len(sys.argv) > 1 else "https://github.com/FiloSottile/age"
base = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8090/api/mcp"
version = "2026-07-28"
headers = {
    "Authorization": f"Bearer {api_key}",
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
    "MCP-Protocol-Version": version,
}


def tool(client: httpx.Client, name: str, arguments: dict) -> dict:
    request_headers = headers | {"MCP-Method": "tools/call", "MCP-Name": name}
    params = {
        "name": name,
        "arguments": arguments,
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientCapabilities": {},
        },
    }
    response = client.post(
        base, headers=request_headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params},
    )
    response.raise_for_status()
    data = response.json()["result"]
    return data.get("structuredContent") or json.loads(data["content"][0]["text"])


with httpx.Client(timeout=45) as client:
    started = tool(client, "start_scan", {"target": target})
    if "error" in started:
        raise RuntimeError(f"start_scan failed: {started['error']}")
    scan_id = started["scan_id"]
    print(f"queued scan_id={scan_id} target={target}", flush=True)
    for _ in range(180):
        state = tool(client, "get_scan", {"scan_id": scan_id})
        if state.get("status") in {"done", "failed", "canceled"}:
            break
        sleep(1)
    else:
        raise RuntimeError("scan did not finish within three minutes")
    if state["status"] != "done":
        raise RuntimeError(f"scan ended with {state}")
    findings = tool(client, "list_findings", {"scan_id": scan_id, "limit": 5})
    coverage = tool(client, "coverage_report", {"scan_id": scan_id})
    print(json.dumps({
        "status": state["status"],
        "commit": state.get("commit"),
        "summary": state.get("summary"),
        "findings_total": findings.get("total"),
        "coverage_counts": coverage.get("counts_by_status"),
    }, indent=2), flush=True)

    missing = tool(client, "start_scan", {
        "target": "https://github.com/FiloSottile/encrypp-no-such-public-repo-20261231",
    })
    assert missing.get("error", {}).get("code") == "repository_not_authorized", missing
    print("unavailable repository denied without a GitHub App", flush=True)
