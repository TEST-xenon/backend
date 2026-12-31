"""Real Docker end-to-end verification for research DB isolation, outage retry, drafts, and cleanup."""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from time import sleep

import httpx

DEV_ROOT = Path(__file__).resolve().parents[1]
DOCKER_BIN = Path(r"C:\Users\Sarvapriya Harsh\AppData\Local\Programs\DockerDesktop\resources\bin")
DOCKER = str(DOCKER_BIN / "docker.exe") if DOCKER_BIN.exists() else "docker"
BASE = "http://127.0.0.1:8090"


def _tool(client: httpx.Client, key: str, name: str, arguments: dict | None = None, *, path: str = "/api/mcp") -> dict:
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "MCP-Method": "tools/call",
        "MCP-Name": name,
    }
    params = {
        "name": name,
        "arguments": arguments or {},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}},
    }
    r = client.post(
        BASE + path,
        headers=headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params},
    )
    r.raise_for_status()
    res = r.json()["result"]
    return res.get("structuredContent") or json.loads(res["content"][0]["text"])


def _compose(*args: str, env_override: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if DOCKER_BIN.exists():
        env["PATH"] = f"{DOCKER_BIN};{env['PATH']}"
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [DOCKER, "compose", "-f", "compose.yml", *args],
        cwd=DEV_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def _research_psql(sql: str) -> str:
    return subprocess.run(
        [DOCKER, "exec", "encrypp-mcp-dev-research-db-1", "psql", "-U", "postgres", "-d", "research", "-Atc", sql],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _mcp_psql(sql: str) -> str:
    return subprocess.run(
        [DOCKER, "exec", "encrypp-mcp-dev-db-1", "psql", "-U", "postgres", "-d", "mcp", "-Atc", sql],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def main() -> int:
    key = (DEV_ROOT / "secrets" / "local_api_key").read_text(encoding="ascii").strip()
    headers = {"Authorization": f"Bearer {key}"}

    with httpx.Client(timeout=30) as client:
        # 1. Verify /api/mcp and /mcp status + unauthenticated rejection
        assert client.post(BASE + "/api/mcp", json={}).status_code == 401
        status = _tool(client, key, "data_status")
        assert status["research_enabled"] is True, status

        # 2. Verify lookup_algorithm + list_findings + outage resilience
        assert _tool(client, key, "lookup_algorithm", {"name": "AES"})["found"] is True
        assert _tool(client, key, "lookup_algorithm", {"name": "DoesNotExistXYZ"}) == {"found": False}

        started = _tool(client, key, "start_scan", {"target": "sample:python"})
        scan_id = started["scan_id"]
        for _ in range(60):
            state = _tool(client, key, "get_scan", {"scan_id": scan_id})
            if state["status"] in ("done", "failed"):
                break
            sleep(1)
        assert state["status"] == "done", state

        listed = _tool(client, key, "list_findings", {"scan_id": scan_id, "triage": "review", "min_severity": "info"})
        assert listed["total"] > 0

        # Wait up to 15s for async outbox flush to research-db
        for _ in range(15):
            n_lookup = int(_research_psql("SELECT count(*) FROM research.lookup_events"))
            n_filter = int(_research_psql("SELECT coalesce(sum(call_count),0) FROM research.finding_filter_usage"))
            if n_lookup >= 2 and n_filter >= 1:
                break
            sleep(1)
        assert int(_research_psql("SELECT count(*) FROM research.lookup_events WHERE matched = true")) >= 1
        assert int(_research_psql("SELECT count(*) FROM research.lookup_events WHERE matched = false")) >= 1
        assert int(_research_psql("SELECT coalesce(sum(call_count),0) FROM research.finding_filter_usage")) >= 1

        # 3. Stop research-ingest to prove MCP scans/lookups continue working during ingestion outage
        _compose("stop", "research-ingest")
        try:
            assert _tool(client, key, "lookup_algorithm", {"name": "MD5"})["found"] is True
            outage_scan = _tool(client, key, "start_scan", {"target": "sample:go"})
            for _ in range(60):
                st2 = _tool(client, key, "get_scan", {"scan_id": outage_scan["scan_id"]})
                if st2["status"] in ("done", "failed"):
                    break
                sleep(1)
            assert st2["status"] == "done", st2
            sleep(6)  # Allow one delivery attempt against stopped research-ingest
            assert client.get(BASE + "/metrics").status_code == 403  # Loopback/token guard blocks non-loopback proxy
            metrics_out = subprocess.run(
                [DOCKER, "exec", "encrypp-mcp-dev-api-1", "python", "-c",
                 "import urllib.request; req=urllib.request.Request('http://127.0.0.1:8080/metrics', headers={'Host':'127.0.0.1:8090'}); print(urllib.request.urlopen(req, timeout=3).read().decode())"],
                capture_output=True, text=True, check=True,
            ).stdout
            m = json.loads(metrics_out)
            assert m["research_outbox"]["pending"] >= 1
            assert m["research_outbox"]["failures_total"] >= 1
        finally:
            _compose("start", "research-ingest")
            for _ in range(20):
                st_ing = subprocess.run(
                    [DOCKER, "inspect", "--format", "{{.State.Health.Status}}", "encrypp-mcp-dev-research-ingest-1"],
                    capture_output=True, text=True, check=True,
                ).stdout.strip()
                if st_ing == "healthy":
                    break
                sleep(0.5)

        # Fast-forward outbox backoff and verify delivery recovers
        _mcp_psql("UPDATE mcp.research_outbox SET next_attempt_at = now() - interval '1 second' WHERE status='pending'")
        for _ in range(15):
            md5_count = int(_research_psql("SELECT count(*) FROM research.lookup_events WHERE normalized_term='md5'"))
            if md5_count >= 1:
                break
            sleep(1)
        assert md5_count >= 1

        # 4. Exact-payload draft + review HTML + confirmation + withdrawal/deletion
        assert client.post(BASE + "/research/consent", headers=headers, json={"research_opt_in": True}).status_code == 200
        draft = _tool(client, key, "submit_detection_feedback", {
            "label": "false_positive",
            "scan_id": scan_id,
            "explanation": "Secret token=" + "ghp_" + "1234567890abcdefghijklmnop check",
            "code_context": "hashlib.md5(b'ok')",
        })
        assert draft["status"] == "pending_user_confirmation"
        assert "ghp_123456" not in json.dumps(draft)
        assert client.get(f"{BASE}/research/review/{draft['draft_id']}").status_code == 200
        fetched = client.get(f"{BASE}/research/drafts/{draft['draft_id']}", headers=headers).json()
        assert fetched["payload_sha256"] == sha256(
            json.dumps(fetched["payload"], sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        # Must refuse without confirm_code_context
        assert client.post(
            f"{BASE}/research/drafts/{draft['draft_id']}/confirm",
            headers=headers,
            json={"confirm": True, "payload_sha256": fetched["payload_sha256"], "confirm_code_context": False},
        ).status_code == 422

        confirmed = client.post(
            f"{BASE}/research/drafts/{draft['draft_id']}/confirm",
            headers=headers,
            json={"confirm": True, "payload_sha256": fetched["payload_sha256"], "confirm_code_context": True},
        )
        assert confirmed.status_code == 200 and confirmed.json()["confirmed"] is True

        subs = client.get(BASE + "/research/submissions", headers=headers).json()["submissions"]
        assert any(s["submission_id"] == draft["draft_id"] and s["review_status"] == "unverified" for s in subs)

        # Clean up test scans and all research data for this actor
        assert client.delete(BASE + "/research/data", headers=headers).status_code == 200
        sleep(2)
        assert int(_research_psql("SELECT count(*) FROM research.submissions")) == 0
        assert int(_research_psql("SELECT count(*) FROM research.lookup_events")) == 0
        _tool(client, key, "delete_scan", {"scan_id": scan_id})
        _tool(client, key, "delete_scan", {"scan_id": outage_scan["scan_id"]})

    print("Docker research layer, outage retry, exact-payload confirm, and deletion verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
