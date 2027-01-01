"""1,000-user concurrency, atomic scan admission, and product-boundary Docker harness.

Exercises the real Dockerized MCP API (`--workers 2`), worker (`WORKER_COUNT=2`),
fetcher (`GITHUB_FETCH_ENABLED=false`), analyzer, and PostgreSQL with a disposable
local JWKS identity provider (`compose.load-test.yml`). Never touches production or
the static encrypp.com/mcp guide page.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import time
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import httpx
import jwt
from jwt.algorithms import RSAAlgorithm

DEV_ROOT = Path(__file__).resolve().parents[1]
SECRETS_DIR = DEV_ROOT / "secrets"
JWKS_FILE = SECRETS_DIR / "load_test_jwks.json"
PRIVATE_KEY_FILE = SECRETS_DIR / "load_test_idp_private.pem"
ISSUER = "https://disposable-idp.local/auth/v1"
AUDIENCE = "https://mcp.encrypp.com/mcp"
KID = "load-test-kid-1"


def _docker_exe() -> str:
    found = shutil.which("docker")
    if found:
        return found
    win_default = Path(r"C:\Users\Sarvapriya Harsh\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe")
    if win_default.is_file():
        return str(win_default)
    return "docker"


def _compose_cmd(project: str, *extra: str) -> list[str]:
    return [
        _docker_exe(),
        "compose",
        "-p",
        project,
        "-f",
        str(DEV_ROOT / "compose.yml"),
        "-f",
        str(DEV_ROOT / "compose.load-test.yml"),
        *extra,
    ]


def _run(cmd: list[str], *, input_text: str | None = None) -> str:
    res = subprocess.run(cmd, input=input_text, text=True, capture_output=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
    return res.stdout


def _psql(project: str, sql: str) -> str:
    return _run(_compose_cmd(project, "exec", "-T", "db", "psql", "-U", "postgres", "-d", "mcp", "-Atqc", sql))


def prepare_disposable_idp_keys() -> rsa.RSAPrivateKey:
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    PRIVATE_KEY_FILE.write_bytes(pem)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": KID, "alg": "RS256", "use": "sig"})
    JWKS_FILE.write_text(json.dumps({"keys": [jwk]}, indent=2), encoding="utf-8")
    return priv


def load_private_key() -> rsa.RSAPrivateKey:
    raw = PRIVATE_KEY_FILE.read_bytes()
    loaded = serialization.load_pem_private_key(raw, password=None)
    assert isinstance(loaded, rsa.RSAPrivateKey)
    return loaded


def mint_jwt(
    priv: rsa.RSAPrivateKey,
    *,
    sub: str,
    aud: str = AUDIENCE,
    client_id: str = "browser-load-test",
    exp_offset: int = 1800,
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": ISSUER,
            "aud": aud,
            "sub": sub,
            "user_id": sub,
            "role": "authenticated",
            "client_id": client_id,
            "is_anonymous": False,
            "iat": now,
            "exp": now + exp_offset,
        },
        priv,
        algorithm="RS256",
        headers={"kid": KID},
    )


def call_mcp(
    client: httpx.Client,
    base_url: str,
    token: str,
    name: str,
    arguments: dict[str, Any],
    *,
    host_header: str = "mcp.encrypp.com",
    path: str = "/mcp",
) -> tuple[float, int, dict[str, Any]]:
    t0 = time.perf_counter()
    resp = client.post(
        base_url + path,
        headers={
            "Authorization": f"Bearer {token}",
            "Host": host_header,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2026-07-28",
            "MCP-Method": "tools/call",
            "MCP-Name": name,
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            },
        },
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if resp.status_code != 200:
        return dt_ms, resp.status_code, {"http_error": resp.status_code, "body": resp.text[:300]}
    body = resp.json()
    res = body.get("result") or {}
    if "structuredContent" not in res:
        return dt_ms, resp.status_code, {"error": {"code": "protocol_error", "body": body}}
    return dt_ms, resp.status_code, res["structuredContent"]


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((len(sorted_vals) - 1) * p))))
    return round(sorted_vals[idx], 2)


def summarize_latencies(latencies_ms: list[float], elapsed_s: float) -> dict[str, Any]:
    s = sorted(latencies_ms)
    return {
        "requests": len(s),
        "elapsed_seconds": round(elapsed_s, 3),
        "rps": round(len(s) / elapsed_s, 2) if elapsed_s > 0 else 0.0,
        "p50_ms": percentile(s, 0.50),
        "p95_ms": percentile(s, 0.95),
        "p99_ms": percentile(s, 0.99),
        "max_ms": round(max(s), 2) if s else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Encrypp hosted MCP 1,000-user Docker load harness")
    parser.add_argument("--prepare-jwks", action="store_true", help="Generate disposable RSA keypair + public JWKS and exit.")
    parser.add_argument("--base-url", default="http://127.0.0.1:18090", help="Docker local-proxy base URL")
    parser.add_argument("--project", default="mcp-load-test", help="Isolated Docker Compose project name")
    parser.add_argument("--users", type=int, default=1000, help="Number of distinct simulated accounts")
    parser.add_argument("--concurrency", type=int, default=48, help="Concurrent client threads")
    parser.add_argument("--reads-per-user", type=int, default=2, help="Read calls per user in Phase B")
    parser.add_argument("--mixed-scans", type=int, default=12, help="Queued sample:python fixture scans in Phase E")
    args = parser.parse_args()

    if args.prepare_jwks:
        prepare_disposable_idp_keys()
        print(f"Prepared disposable JWKS at {JWKS_FILE}")
        return 0

    priv = load_private_key() if PRIVATE_KEY_FILE.is_file() else prepare_disposable_idp_keys()
    report: dict[str, Any] = {
        "base_url": args.base_url,
        "compose_project": args.project,
        "users": args.users,
        "concurrency": args.concurrency,
        "simulated_auth": "disposable_jwks_rs256_local_idp",
        "github_fetch_enabled": False,
    }

    limits = httpx.Limits(max_connections=max(100, args.concurrency + 32), max_keepalive_connections=0)
    with httpx.Client(timeout=30.0, limits=limits) as client:
        # Pre-flight: Wait for health and verify route metadata + negative gates.
        for _ in range(30):
            try:
                if client.get(args.base_url + "/healthz").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.5)

        meta_canon = client.get(
            args.base_url + "/.well-known/oauth-protected-resource/mcp",
            headers={"Host": "mcp.encrypp.com"},
        )
        assert meta_canon.status_code == 200 and meta_canon.json()["resource"] == "https://mcp.encrypp.com/mcp"
        meta_compat = client.get(
            args.base_url + "/.well-known/oauth-protected-resource/api/mcp",
            headers={"Host": "encrypp.com"},
        )
        assert meta_compat.status_code == 200 and meta_compat.json()["resource"] == "https://encrypp.com/api/mcp"
        assert client.post(args.base_url + "/mcp", headers={"Host": "mcp.encrypp.com"}).status_code == 401
        assert client.post(args.base_url + "/api/mcp", headers={"Host": "encrypp.com"}).status_code == 401
        assert client.get(args.base_url + "/metrics").status_code == 403  # loopback-only behind proxy

        # Wrong audience token must be rejected cleanly with 401.
        wrong_aud_tok = mint_jwt(priv, sub="00000000-0000-4000-8000-000000000001", aud="authenticated")
        _, wrong_status, _ = call_mcp(client, args.base_url, wrong_aud_tok, "data_status", {})
        assert wrong_status == 401, f"Expected 401 for wrong audience token, got {wrong_status}"

        # Disabled GITHUB_FETCH_ENABLED must stay fail-closed.
        probe_tok = mint_jwt(priv, sub="00000000-0000-4000-8000-000000000002")
        _, gh_status, gh_body = call_mcp(
            client,
            args.base_url,
            probe_tok,
            "start_scan",
            {"target": "https://github.com/FiloSottile/age"},
        )
        assert gh_status == 200 and gh_body.get("error", {}).get("code") == "github_fetch_disabled", gh_body

        # Phase A: Provision N disposable accounts via real OAuth JWT verification against disposable JWKS.
        subs = [f"10000000-0000-4000-8000-{i:012d}" for i in range(1, args.users + 1)]
        tokens = {sub: mint_jwt(priv, sub=sub) for sub in subs}

        def provision_one(sub: str) -> tuple[float, int, dict[str, Any]]:
            return call_mcp(client, args.base_url, tokens[sub], "data_status", {})

        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            prov_res = list(pool.map(provision_one, subs))
        prov_elapsed = time.perf_counter() - t0
        prov_ok = sum(1 for _, st, body in prov_res if st == 200 and "scanner_version" in body)
        assert prov_ok == args.users, f"Provisioning expected {args.users}, got {prov_ok}: {[x for x in prov_res if x[1] != 200][:5]}"
        report["phase_a_provision_1000_users"] = {
            **summarize_latencies([dt for dt, _, _ in prov_res], prov_elapsed),
            "succeeded": prov_ok,
        }

        # Seed 1 completed disposable scan + result row per account directly in DB.
        seeded_sql = """
        WITH target_accts AS (
            SELECT i.account_id, i.subject
              FROM mcp.identities i
             WHERE i.issuer = 'https://disposable-idp.local/auth/v1'
               AND i.subject LIKE '10000000-0000-4000-8000-%'
        ),
        inserted_scans AS (
            INSERT INTO mcp.scans (account_id, kind, target, status, created_at, finished_at)
            SELECT account_id, 'sample', 'sample:python', 'done', now() - interval '2 days', now() - interval '2 days'
              FROM target_accts t
             WHERE NOT EXISTS (
                 SELECT 1 FROM mcp.scans existing
                  WHERE existing.account_id = t.account_id AND existing.status = 'done'
             )
            RETURNING id, account_id
        ),
        inserted_results AS (
            INSERT INTO mcp.scan_results (scan_id, summary, findings, coverage, leads)
            SELECT id,
                   '{"files_seen":3,"files_read":3,"review":1,"scanner_version":"0.6.0-load","data_version":"2026-12"}'::jsonb,
                   '[{"id":"f-md5-1","triage":"review","severity":"high","algorithm":"MD5","evidence":"called","file":"app.py","line":12}]'::jsonb,
                   '{"files":[{"file":"app.py","status":"read"}],"gaps":[]}'::jsonb,
                   '[]'::jsonb
              FROM inserted_scans
            ON CONFLICT DO NOTHING
        )
        SELECT count(*) FROM inserted_scans;
        -- FETCH_PAIRS
        """
        _psql(args.project, seeded_sql.split("-- FETCH_PAIRS")[0])
        raw_pairs = _psql(args.project, """
            SELECT i.subject, s.id::text
              FROM mcp.identities i
              JOIN mcp.scans s ON s.account_id = i.account_id AND s.status = 'done'
             WHERE i.issuer = 'https://disposable-idp.local/auth/v1'
               AND i.subject LIKE '10000000-0000-4000-8000-%'
             ORDER BY i.subject;
        """)
        scan_by_sub: dict[str, str] = {}
        for line in raw_pairs.splitlines():
            if "|" in line:
                sub, sid = line.split("|", 1)
                scan_by_sub[sub] = sid
        assert len(scan_by_sub) >= args.users, f"Expected {args.users} seeded scans, got {len(scan_by_sub)}"

        # Cross-account isolation check between user 1 and user 2.
        _, iso_st, iso_body = call_mcp(client, args.base_url, tokens[subs[1]], "get_scan", {"scan_id": scan_by_sub[subs[0]]})
        assert iso_st == 200 and iso_body.get("error", {}).get("code") == "not_found", iso_body

        # Phase B: 1,000-user read load across both /mcp (canonical) and /api/mcp (compat).
        read_tasks: list[tuple[str, str, dict[str, Any], str, str]] = []
        for idx, sub in enumerate(subs):
            sid = scan_by_sub[sub]
            use_compat = (idx % 5 == 0)
            h = "encrypp.com" if use_compat else "mcp.encrypp.com"
            p = "/api/mcp" if use_compat else "/mcp"
            read_tasks.append((sub, "list_findings", {"scan_id": sid, "triage": "review", "limit": 20}, h, p))
            if args.reads_per_user >= 2:
                tool_name = "lookup_algorithm" if idx % 2 == 0 else "coverage_report"
                tool_args = {"name": "MD5"} if tool_name == "lookup_algorithm" else {"scan_id": sid, "limit": 20}
                read_tasks.append((sub, tool_name, tool_args, h, p))

        def run_read(item: tuple[str, str, dict[str, Any], str, str]) -> tuple[float, int, dict[str, Any]]:
            sub, tname, targs, h, p = item
            return call_mcp(client, args.base_url, tokens[sub], tname, targs, host_header=h, path=p)

        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            read_res = list(pool.map(run_read, read_tasks))
        read_elapsed = time.perf_counter() - t0
        read_ok = sum(1 for _, st, body in read_res if st == 200 and "error" not in body)
        read_errors = Counter(body.get("error", {}).get("code", f"http_{st}") for _, st, body in read_res if st != 200 or "error" in body)
        assert read_ok == len(read_tasks), f"Read phase errors: {read_errors}"
        report["phase_b_1000_user_read_load"] = {
            **summarize_latencies([dt for dt, _, _ in read_res], read_elapsed),
            "succeeded": read_ok,
            "errors": dict(read_errors),
        }

        # Phase C: Atomic Admission Burst Tests (pausing worker so queued bounds stay deterministic at peak).
        _run(_compose_cmd(args.project, "pause", "worker"))
        try:
            # C1: 80 distinct accounts simultaneously submit against MAX_TOTAL_PENDING=50.
            burst_subs = subs[:80]

            def submit_sample(sub: str) -> tuple[float, int, dict[str, Any]]:
                return call_mcp(client, args.base_url, tokens[sub], "start_scan", {"target": "sample:python"})

            with ThreadPoolExecutor(max_workers=80) as pool:
                c1_res = list(pool.map(submit_sample, burst_subs))

            c1_accepted = [body["scan_id"] for _, st, body in c1_res if st == 200 and "scan_id" in body]
            c1_queue_full = [body for _, st, body in c1_res if st == 200 and body.get("error", {}).get("code") == "queue_full"]
            peak_total = int(_psql(args.project, "SELECT count(*) FROM mcp.scans WHERE kind<>'desktop' AND status IN ('queued','fetching','analyzing')").strip())
            assert peak_total == 50, f"Global bound breached! peak_total={peak_total}"
            assert len(c1_accepted) == 50 and len(c1_queue_full) == 30, (len(c1_accepted), len(c1_queue_full))
            _psql(args.project, "DELETE FROM mcp.scans WHERE status='queued'")

            # C2: 12 simultaneous submissions for ONE account against MAX_PER_ACCOUNT_PENDING=2.
            single_sub = subs[90]
            with ThreadPoolExecutor(max_workers=12) as pool:
                c2_res = list(pool.map(submit_sample, [single_sub] * 12))
            c2_accepted = [body["scan_id"] for _, st, body in c2_res if st == 200 and "scan_id" in body]
            c2_queue_full = [body for _, st, body in c2_res if st == 200 and body.get("error", {}).get("code") == "queue_full"]
            peak_single = int(_psql(args.project, f"""
                SELECT count(*) FROM mcp.scans s
                JOIN mcp.identities i ON i.account_id = s.account_id
                WHERE i.subject = '{single_sub}' AND s.kind <> 'desktop' AND s.status IN ('queued','fetching','analyzing')
            """).strip())
            assert peak_single == 2, f"Per-account bound breached! peak_single={peak_single}"
            assert len(c2_accepted) == 2 and len(c2_queue_full) == 10, (len(c2_accepted), len(c2_queue_full))
            _psql(args.project, "DELETE FROM mcp.scans WHERE status='queued'")
        finally:
            _run(_compose_cmd(args.project, "unpause", "worker"))

        report["phase_c_atomic_bursts"] = {
            "global_80_concurrent_accepted": len(c1_accepted),
            "global_80_concurrent_queue_full": len(c1_queue_full),
            "global_db_peak_active_queued": peak_total,
            "single_account_12_concurrent_accepted": len(c2_accepted),
            "single_account_12_concurrent_queue_full": len(c2_queue_full),
            "single_account_db_peak_active_queued": peak_single,
        }

        # Phase D: >25 Local Desktop Scans must NOT exhaust hosted cloud daily quota (25).
        desktop_sub = "20000000-0000-4000-8000-000000000001"
        desktop_tok = mint_jwt(priv, sub=desktop_sub, client_id="desktop-load-test")
        pair_res = call_mcp(client, args.base_url, desktop_tok, "pair_desktop", {})
        assert pair_res[1] == 200 and "pair_code" in pair_res[2], pair_res
        claim_resp = client.post(
            args.base_url + "/desktop/pair/claim",
            headers={"Host": "mcp.encrypp.com"},
            json={"pair_code": pair_res[2]["pair_code"]},
        )
        assert claim_resp.status_code == 200, claim_resp.text
        device_token = claim_resp.json()["device_token"]
        reg_resp = client.post(
            args.base_url + "/desktop/folders",
            headers={"Host": "mcp.encrypp.com", "Authorization": f"Bearer {device_token}"},
            json={"folder_id": "proj_alpha", "label": "Project Alpha"},
        )
        assert reg_resp.status_code == 200, reg_resp.text

        local_scans_completed = 0
        for _ in range(28):
            st_res = call_mcp(client, args.base_url, desktop_tok, "start_local_scan", {"folder_id": "proj_alpha"})
            assert st_res[1] == 200 and "scan_id" in st_res[2], f"Local scan failed at #{local_scans_completed + 1}: {st_res}"
            sid = st_res[2]["scan_id"]
            jobs_resp = client.get(
                args.base_url + "/desktop/jobs",
                headers={"Host": "mcp.encrypp.com", "Authorization": f"Bearer {device_token}"},
            )
            assert jobs_resp.status_code == 200
            comp_resp = client.post(
                args.base_url + f"/desktop/jobs/{sid}/complete",
                headers={"Host": "mcp.encrypp.com", "Authorization": f"Bearer {device_token}"},
                json={
                    "summary": {"files_analyzed": 1, "total_findings": 0, "weak_count": 0, "quantum_vulnerable_count": 0, "coverage_gaps": 0},
                    "findings": [],
                    "coverage": {"files_analyzed": 1, "files_total": 1, "coverage_percent": 100, "gaps": 0},
                },
            )
            assert comp_resp.status_code == 200, comp_resp.text
            local_scans_completed += 1

        # Cloud hosted scan for the same desktop user must STILL succeed after 28 local scans.
        hosted_after_local = call_mcp(client, args.base_url, desktop_tok, "start_scan", {"target": "sample:python"})
        assert hosted_after_local[1] == 200 and "scan_id" in hosted_after_local[2], hosted_after_local
        report["phase_d_local_scan_boundary"] = {
            "completed_local_desktop_scans": local_scans_completed,
            "cloud_daily_limit": 25,
            "subsequent_hosted_scan_admitted": True,
        }

        # Phase E: Mixed concurrent read load + real queued fixture scans processed by worker -> fetcher -> analyzer.
        mixed_subs = subs[100:100 + args.mixed_scans]
        mixed_ids: list[str] = []
        t_mix_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(call_mcp, client, args.base_url, tokens[s], "start_scan", {"target": "sample:python"}) for s in mixed_subs]
            bg_reads = [pool.submit(run_read, item) for item in read_tasks[:200]]
            for fut in futs:
                _, st, body = fut.result()
                assert st == 200 and "scan_id" in body, body
                mixed_ids.append(body["scan_id"])
            bg_ok = sum(1 for fut in bg_reads if fut.result()[1] == 200 and "error" not in fut.result()[2])

        # Wait for all worker scans (including hosted_after_local) to finish.
        pending_ids = [(tokens[s], sid) for s, sid in zip(mixed_subs, mixed_ids)]
        pending_ids.append((desktop_tok, hosted_after_local[2]["scan_id"]))
        deadline = time.monotonic() + 120.0
        done_ids: set[str] = set()
        failed_ids: dict[str, Any] = {}
        while time.monotonic() < deadline and len(done_ids) + len(failed_ids) < len(pending_ids):
            for tok, sid in pending_ids:
                if sid in done_ids or sid in failed_ids:
                    continue
                _, st, body = call_mcp(client, args.base_url, tok, "get_scan", {"scan_id": sid, "wait_seconds": 0})
                if st == 200 and body.get("status") == "done":
                    done_ids.add(sid)
                elif st == 200 and body.get("status") in ("failed", "canceled"):
                    failed_ids[sid] = body
            if len(done_ids) + len(failed_ids) < len(pending_ids):
                time.sleep(0.5)
        mix_elapsed = time.perf_counter() - t_mix_start
        assert not failed_ids and len(done_ids) == len(pending_ids), f"Mixed worker failure: done={len(done_ids)}/{len(pending_ids)} failed={failed_ids}"

        report["phase_e_mixed_worker_execution"] = {
            "real_worker_scans_completed": len(done_ids),
            "concurrent_background_reads_ok": bg_ok,
            "elapsed_seconds": round(mix_elapsed, 3),
        }

    # Verify /work checkout dir is empty on fetcher & capture internal loopback /metrics snapshot.
    work_leftovers = _run(_compose_cmd(args.project, "exec", "-T", "fetcher", "sh", "-c", "ls -A /work || true")).strip()
    assert work_leftovers == "", f"Checkout leftovers found in /work: {work_leftovers}"
    metrics_raw = _run(
        _compose_cmd(
            args.project,
            "exec",
            "-T",
            "api",
            "python",
            "-c",
            "import urllib.request; req=urllib.request.Request('http://127.0.0.1:8080/metrics', headers={'Host':'mcp.encrypp.com'}); print(urllib.request.urlopen(req, timeout=5).read().decode())",
        )
    )
    report["metrics_snapshot"] = json.loads(metrics_raw)
    report["fetcher_work_dir_clean"] = work_leftovers == ""
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
