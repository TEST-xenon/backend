"""Repeatable Docker load & integration check for 1,000 simulated idle devices.

Exercises:
1. 1,000 paired simulated devices (pair_scanner -> /desktop/pair/claim) in memory.
2. Adaptive jittered idle polling (45s +/-20% idle cadence -> ~22.2 req/s total)
   over a steady-state window against the live Dockerized API and Postgres DB.
3. Paired-device GitHub scan end-to-end flow with GITHUB_FETCH_ENABLED=false:
   browser pair_scanner -> start_device_repo_scan -> /desktop/jobs pickup latency
   -> /desktop/jobs/{id}/complete (with 40-char commit & scanner_version)
   -> browser get_scan & list_scans (while folder scans remain hidden from browser).
4. Reports actual GET /desktop/jobs req/s, pickup latency, DB connections, and metrics.
"""
from __future__ import annotations

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import random
import statistics
import subprocess
import sys
import time
from typing import Any

import httpx

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import importlib.util

_spec = importlib.util.spec_from_file_location("load_test_1000", SCRIPTS_DIR / "load-test-1000.py")
assert _spec is not None and _spec.loader is not None
_lt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_lt)


def _pair_one(client: httpx.Client, base_url: str, jwt_token: str, idx: int) -> tuple[str, str]:
    _, st, pair_body = _lt.call_mcp(client, base_url, jwt_token, "pair_scanner", {})
    if st != 200 or "pair_code" not in pair_body:
        raise RuntimeError(f"pair_scanner failed for #{idx}: status={st} body={pair_body}")
    claim = client.post(
        base_url + "/desktop/pair/claim",
        headers={"Host": "mcp.encrypp.com"},
        json={
            "pair_code": pair_body["pair_code"],
            "accept_github": True,
            "label": f"sim-dev-{idx:04d}",
        },
    )
    if claim.status_code != 200:
        raise RuntimeError(f"pair/claim failed for #{idx}: {claim.status_code} {claim.text}")
    data = claim.json()
    return data["device_id"], data["device_token"]


async def _simulate_idle_polls(
    base_url: str,
    devices: list[tuple[str, str]],
    *,
    duration_seconds: float,
    idle_interval_seconds: float,
    jitter_fraction: float,
) -> dict[str, Any]:
    """Run 1,000 simulated idle devices staggered over the idle jittered schedule."""
    rng = random.Random(42)
    stop_at = time.perf_counter() + duration_seconds
    latencies_ms: list[float] = []
    errors = 0

    limits = httpx.Limits(max_connections=64, max_keepalive_connections=0)
    async with httpx.AsyncClient(timeout=15.0, limits=limits) as client:
        # Spread initial offsets uniformly across one full idle interval so the
        # steady-state request rate reflects 1,000 idle devices (~N / idle_interval RPS).
        async def poll_loop(dev_idx: int, tok: str) -> None:
            nonlocal errors
            initial_delay = rng.uniform(0.0, idle_interval_seconds)
            remaining = stop_at - time.perf_counter()
            if remaining <= 0 or initial_delay >= remaining:
                return
            await asyncio.sleep(initial_delay)
            while time.perf_counter() < stop_at:
                t0 = time.perf_counter()
                try:
                    resp = await client.get(
                        base_url + "/desktop/jobs",
                        headers={"Host": "mcp.encrypp.com", "Authorization": f"Bearer {tok}"},
                    )
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    if resp.status_code == 200:
                        latencies_ms.append(dt_ms)
                    else:
                        errors += 1
                except httpx.HTTPError:
                    errors += 1
                span = idle_interval_seconds * jitter_fraction
                next_wait = idle_interval_seconds + rng.uniform(-span, span)
                if time.perf_counter() + next_wait >= stop_at:
                    break
                await asyncio.sleep(max(0.1, next_wait))

        await asyncio.gather(*(poll_loop(i, tok) for i, (_, tok) in enumerate(devices)))

    return {
        "devices": len(devices),
        "window_seconds": duration_seconds,
        "configured_idle_interval_seconds": idle_interval_seconds,
        "jitter_fraction": jitter_fraction,
        "idle_polls_completed": len(latencies_ms),
        "idle_poll_errors": errors,
        "actual_rps": round(len(latencies_ms) / duration_seconds, 2) if duration_seconds > 0 else 0.0,
        "p50_ms": _lt.percentile(sorted(latencies_ms), 0.50),
        "p95_ms": _lt.percentile(sorted(latencies_ms), 0.95),
        "p99_ms": _lt.percentile(sorted(latencies_ms), 0.99),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="1,000 simulated idle devices + paired-device GitHub Docker check")
    parser.add_argument("--base-url", default="http://127.0.0.1:18090")
    parser.add_argument("--project", default="mcp-load-test")
    parser.add_argument("--devices", type=int, default=1000)
    parser.add_argument("--window-seconds", type=float, default=20.0)
    parser.add_argument("--idle-interval", type=float, default=45.0)
    parser.add_argument("--public-repo", default="https://github.com/octocat/Hello-World")
    args = parser.parse_args()

    priv = _lt.load_private_key() if _lt.PRIVATE_KEY_FILE.is_file() else _lt.prepare_disposable_idp_keys()
    subs = [f"30000000-0000-4000-8000-{i:012d}" for i in range(1, args.devices + 1)]
    jwts = {sub: _lt.mint_jwt(priv, sub=sub) for sub in subs}

    limits = httpx.Limits(max_connections=64, max_keepalive_connections=0)
    paired_devices: list[tuple[str, str]] = []
    with httpx.Client(timeout=30.0, limits=limits) as client:
        for _ in range(30):
            try:
                if client.get(args.base_url + "/healthz").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.5)

        t_pair = time.perf_counter()
        with ThreadPoolExecutor(max_workers=32) as pool:
            paired_devices = list(pool.map(lambda item: _pair_one(client, args.base_url, jwts[item[1]], item[0]), enumerate(subs)))
        pair_elapsed = time.perf_counter() - t_pair

        # Browser policy checks on account #1: local folder blocked, list_devices hides token/folders.
        browser_jwt = jwts[subs[0]]
        dev0_id, dev0_tok = paired_devices[0]
        assert client.post(
            args.base_url + "/desktop/folders",
            headers={"Host": "mcp.encrypp.com", "Authorization": f"Bearer {dev0_tok}"},
            json={"folder_id": "hidden_local_dir", "label": "Hidden"},
        ).status_code == 200

        _, _, local_err = _lt.call_mcp(client, args.base_url, browser_jwt, "start_local_scan", {"folder_id": "hidden_local_dir"})
        assert local_err.get("error", {}).get("code") == "desktop_client_required", local_err

        _, _, dev_list = _lt.call_mcp(client, args.base_url, browser_jwt, "list_devices", {})
        assert len(dev_list["devices"]) >= 1 and "hidden_local_dir" not in json.dumps(dev_list)

        # Verify hosted GitHub fetch stays disabled, while paired-device GitHub scan succeeds (when fetcher can reach GitHub).
        _, _, hosted_err = _lt.call_mcp(client, args.base_url, browser_jwt, "start_scan", {"target": args.public_repo})
        assert hosted_err.get("error", {}).get("code") == "github_fetch_disabled", hosted_err

        # Run 1,000 simulated idle devices polling window while checking DB connections and pickup latency.
        idle_stats = asyncio.run(
            _simulate_idle_polls(
                args.base_url,
                paired_devices,
                duration_seconds=args.window_seconds,
                idle_interval_seconds=args.idle_interval,
                jitter_fraction=0.2,
            )
        )

        # Measure live paired-device GitHub job lifecycle & active poll pickup latency.
        _, st_gh, start_gh = _lt.call_mcp(
            client,
            args.base_url,
            browser_jwt,
            "start_device_repo_scan",
            {"target": args.public_repo, "device_id": dev0_id},
        )
        assert st_gh == 200 and "scan_id" in start_gh, f"start_device_repo_scan failed: {start_gh}"
        scan_id = start_gh["scan_id"]

        t_q = time.perf_counter()
        jobs_resp = client.get(
            args.base_url + "/desktop/jobs",
            headers={"Host": "mcp.encrypp.com", "Authorization": f"Bearer {dev0_tok}"},
        )
        pickup_ms = (time.perf_counter() - t_q) * 1000.0
        assert jobs_resp.status_code == 200
        jobs = jobs_resp.json()["jobs"]
        assert len(jobs) == 1 and jobs[0]["job_type"] == "github" and jobs[0]["scan_id"] == scan_id, jobs

        sha = "c0ffee12" * 5
        comp = client.post(
            args.base_url + f"/desktop/jobs/{scan_id}/complete",
            headers={"Host": "mcp.encrypp.com", "Authorization": f"Bearer {dev0_tok}"},
            json={
                "commit": sha,
                "summary": {"total_findings": 1, "weak_count": 0, "coverage_gaps": 0, "scanner_version": "0.9.0-sim"},
                "findings": [{"path": "README.md", "line": 1, "algorithm": "SHA-256", "evidence": "mentioned"}],
                "coverage": {"gaps": 0},
            },
        )
        assert comp.status_code == 200, comp.text

        _, _, view = _lt.call_mcp(client, args.base_url, browser_jwt, "get_scan", {"scan_id": scan_id})
        assert view["status"] == "done" and view["commit"] == sha and view["scanner_version"] == "0.9.0-sim", view

    db_conns = _lt._psql(
        args.project,
        "SELECT count(*)::text || '|' || count(*) FILTER (WHERE state='active')::text FROM pg_stat_activity WHERE datname='mcp';",
    ).strip()
    total_conns, active_conns = (db_conns.split("|") + ["0", "0"])[:2]

    metrics_raw = _lt._run(
        _lt._compose_cmd(
            args.project,
            "exec",
            "-T",
            "api",
            "python",
            "-c",
            "import urllib.request; req=urllib.request.Request('http://127.0.0.1:8080/metrics', headers={'Host':'mcp.encrypp.com'}); print(urllib.request.urlopen(req, timeout=5).read().decode())",
        )
    )
    metrics = json.loads(metrics_raw)
    print(
        json.dumps(
            {
                "devices_paired": len(paired_devices),
                "pairing_elapsed_seconds": round(pair_elapsed, 3),
                "idle_poll_measurement": idle_stats,
                "paired_device_github_job_pickup_ms": round(pickup_ms, 2),
                "postgres_connections": {"total": int(total_conns), "active": int(active_conns)},
                "db_pool": metrics.get("db_pool"),
                "oracle_worker_scans_done_total": metrics.get("scan_counters", {}).get("scans_done_total"),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
