"""Compare every local sample scan with a direct run of the same scanner source."""
from pathlib import Path
from time import sleep
import json
import subprocess
import tempfile

import httpx

root = Path(__file__).resolve().parents[1]
scanner = root.parents[1] / "Encryp" / "_workspace" / "refactor" / "current-tagged.exe"
key = (root / "secrets" / "local_api_key").read_text(encoding="ascii").strip()
base = "http://127.0.0.1:8090"
headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json",
           "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
           "MCP-Method": "tools/call"}


def identity(f: dict) -> tuple:
    return (f.get("file"), f.get("line"), f.get("rule"), f.get("algorithm"), f.get("status"))


with httpx.Client(timeout=30) as client:
    def tool(name: str, arguments: dict) -> dict:
        params = {"name": name, "arguments": arguments,
                  "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {}}}
        response = client.post(base + "/api/mcp", headers=headers | {"MCP-Name": name},
                               json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        response.raise_for_status()
        result = response.json()["result"]
        assert "structuredContent" in result, (name, result)
        assert len(json.dumps(result)) <= 30000, name
        answer = result["structuredContent"]
        if answer.get("error", {}).get("code") == "rate_limited":
            sleep(61)
            return tool(name, arguments)
        return answer

    for sample in sorted(p for p in (root / "samples").iterdir() if p.is_dir()):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "direct.json"
            direct = subprocess.run([str(scanner), "--offline", "scan", str(sample), "--format", "json",
                                     "--output", str(output), "--no-git", "--no-ignore", "--no-config",
                                     "--no-suppress", "--workers", "2"], capture_output=True, text=True)
            assert direct.returncode in (0, 1), (sample.name, direct.stderr[-300:])
            expected = json.loads(output.read_text(encoding="utf-8"))
        started = tool("start_scan", {"target": "sample:" + sample.name})
        assert "scan_id" in started, (sample.name, started)
        scan_id = started["scan_id"]
        for _ in range(40):
            state = tool("get_scan", {"scan_id": scan_id, "wait_seconds": 5})
            if state["status"] in ("done", "failed"):
                break
        assert state["status"] == "done", (sample.name, state)
        actual_findings = []
        for triage in ("review", "background"):
            cursor = "0"
            while True:
                page = tool("list_findings", {"scan_id": scan_id, "triage": triage, "limit": 100, "cursor": cursor})
                actual_findings.extend(page["findings"])
                if "next_cursor" not in page:
                    break
                cursor = page["next_cursor"]
        assert sorted(map(identity, expected["findings"])) == sorted(map(identity, actual_findings)), sample.name
        gaps = []
        cursor = "0"
        while True:
            page = tool("coverage_report", {"scan_id": scan_id, "limit": 100, "cursor": cursor})
            gaps.extend(page["gaps"])
            if "next_cursor" not in page:
                break
            cursor = page["next_cursor"]
        assert sorted((g["file"], g["reason"]) for g in expected.get("coverage_gaps", [])) == sorted((g["file"], g["reason"]) for g in gaps), sample.name
        assert state["summary"]["files_seen"] == len(expected.get("coverage_files", [])), sample.name
        assert tool("delete_scan", {"scan_id": scan_id})["deleted"]
        print(sample.name, len(actual_findings), "findings", len(gaps), "gaps")
print("all sample scans matched direct scanner output")
