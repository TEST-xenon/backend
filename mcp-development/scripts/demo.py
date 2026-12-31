"""Local end-to-end MCP demonstration using only disposable credentials."""
from pathlib import Path
from time import sleep
import json

import httpx

root = Path(__file__).resolve().parents[1]
secrets_dir = root / "secrets"
base = "http://127.0.0.1:8090"
key_file = secrets_dir / "local_api_key"
with httpx.Client(timeout=30) as client:
    if not key_file.exists():
        invite = (secrets_dir / "local_invite").read_text(encoding="ascii").strip()
        joined = client.post(base + "/join", json={"invite": invite, "terms": True, "content_consent": False})
        joined.raise_for_status()
        key_file.write_text(joined.json()["api_key"], encoding="ascii")
    key = key_file.read_text(encoding="ascii").strip()
    headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json",
               "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28"}

    def mcp(method: str, params: dict | None = None, version: str = "2026-07-28") -> dict:
        sent = headers | {"MCP-Protocol-Version": version, "MCP-Method": method}
        if method == "tools/call":
            sent["MCP-Name"] = params["name"]
        actual_params = dict(params or {})
        actual_params["_meta"] = {"io.modelcontextprotocol/protocolVersion": version,
                                  "io.modelcontextprotocol/clientCapabilities": {}}
        response = client.post(base + "/api/mcp", headers=sent,
                               json={"jsonrpc": "2.0", "id": 1, "method": method, "params": actual_params})
        if response.status_code >= 400:
            raise RuntimeError(f"MCP {method} returned {response.status_code}: {response.text[:300]}")
        return response.json()

    for version in ("2026-07-28", "2025-11-25"):
        listed = mcp("tools/list", version=version)
        assert "result" in listed, listed
        names = {tool["name"] for tool in listed["result"]["tools"]}
        assert {"lookup_algorithm", "data_status", "start_scan", "get_scan", "list_findings", "coverage_report", "list_scans", "delete_scan"} <= names

    def tool(name: str, arguments: dict | None = None) -> dict:
        response = mcp("tools/call", {"name": name, "arguments": arguments or {}})
        assert "result" in response, response
        result = response["result"]
        return result.get("structuredContent") or json.loads(result["content"][0]["text"])

    for name in ("MD5", "SHA-256", "ML-KEM"):
        answer = tool("lookup_algorithm", {"name": name})
        assert answer["found"], (name, answer)
        print("lookup", name, answer["id"])
    assert tool("lookup_algorithm", {"name": "UnknownAlgo123"}) == {"found": False}
    assert tool("data_status")["data_version"]
    started = tool("start_scan", {"target": "sample:python"})
    scan_id = started["scan_id"]
    for _ in range(120):
        state = tool("get_scan", {"scan_id": scan_id})
        if state["status"] in ("done", "failed"):
            break
        sleep(1)
    assert state["status"] == "done", state
    findings = tool("list_findings", {"scan_id": scan_id, "limit": 100})
    coverage = tool("coverage_report", {"scan_id": scan_id})
    assert findings["total"] > 0 and coverage["counts_by_status"]
    assert any(f.get("algorithm") == "MD5" for f in findings["findings"])
    print("python sample", state["summary"]["review"], "review findings")
    print("answer: the Python sample contains MD5; inspect its scanner finding for the file and line")
    assert tool("delete_scan", {"scan_id": scan_id})["deleted"]
    assert tool("get_scan", {"scan_id": scan_id})["error"]["code"] == "not_found"
    print("local MCP demo passed")
