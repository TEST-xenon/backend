"""End-to-end hosted MCP integration tests with fake DB, Supabase OAuth, GitHub App, and HTTP services.

No external credentials, real GitHub calls, or Docker daemon are required.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
from typing import Any
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import jwt
from jwt.algorithms import RSAAlgorithm
import pytest

MCP_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MCP_ROOT / "services" / "api"))
sys.path.insert(0, str(MCP_ROOT / "services" / "fetcher"))

from mcp_api import app as api_app  # noqa: E402
from mcp_api.github_app import DualAuthorizationChecker, InstallationGrant  # noqa: E402
from mcp_api.jwks_cache import JWKSCache  # noqa: E402
from mcp_api.oauth_metadata import ProtectedResourceConfig, SupabaseAccountBinder  # noqa: E402
from mcp_fetcher import app as fetcher_app  # noqa: E402

ISSUER = "https://project-ref.supabase.co/auth/v1"
SUB_A = str(uuid4())
SUB_B = str(uuid4())
RESOURCE_URL = "https://mcp.encryp.test/mcp"
METADATA_URL = "https://mcp.encryp.test/.well-known/oauth-protected-resource/mcp"
ALLOWED_HOST = "127.0.0.1:8090"


def _make_rsa_pair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": "test-kid-1", "alg": "RS256", "use": "sig"})
    return priv, {"keys": [jwk]}


def _mint_jwt(priv, *, sub: str = SUB_A, exp_offset: int = 300) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": ISSUER,
            "aud": "authenticated",
            "sub": sub,
            "user_id": sub,
            "role": "authenticated",
            "client_id": "client-123",
            "is_anonymous": False,
            "iat": now,
            "exp": now + exp_offset,
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )


class FakeCursorResult:
    def __init__(self, rows: list[dict[str, Any]] | None = None):
        self._rows = rows or []

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class FakeConn:
    """In-memory SQL adapter modeling the exact queries used by mcp_api.app & helpers."""

    def __init__(self, db: "FakeDB") -> None:
        self._db = db

    def __enter__(self):
        self._db._lock.acquire()
        return self

    def __exit__(self, *_):
        self._db._lock.release()
        return False

    def execute(self, sql: str, params=()):
        q = " ".join(sql.split())

        if q.startswith("SELECT pg_advisory_xact_lock"):
            return FakeCursorResult([])

        if q.startswith("SELECT id FROM mcp.accounts WHERE id=%s FOR UPDATE"):
            aid = str(params[0])
            row = self._db.accounts.get(aid)
            return FakeCursorResult([{"id": UUID(aid)}] if row else [])

        if q.startswith("SELECT account_id FROM mcp.entitlements WHERE account_id=%s"):
            aid = str(params[0])
            row = self._db.entitlements.get(aid)
            return FakeCursorResult([{"account_id": UUID(aid)}] if row else [])

        if q.startswith("SELECT max_queued_scans FROM mcp.entitlements WHERE account_id=%s"):
            row = self._db.entitlements.get(str(params[0]))
            return FakeCursorResult([{"max_queued_scans": row["max_queued_scans"]}] if row else [])

        if q.startswith("SELECT status, allow_gap_finder, max_scan_seconds FROM mcp.entitlements WHERE account_id=%s"):
            row = self._db.entitlements.get(str(params[0]))
            return FakeCursorResult([{
                "status": row["status"],
                "allow_gap_finder": row["allow_gap_finder"],
                "max_scan_seconds": row.get("max_scan_seconds", 600),
            }] if row else [])

        if q.startswith("SELECT status, allow_gap_finder FROM mcp.entitlements WHERE account_id=%s"):
            row = self._db.entitlements.get(str(params[0]))
            return FakeCursorResult([{"status": row["status"], "allow_gap_finder": row["allow_gap_finder"]}] if row else [])

        if q.startswith("SELECT * FROM mcp.entitlements WHERE account_id=%s"):
            row = self._db.entitlements.get(str(params[0]))
            return FakeCursorResult([dict(row)] if row else [])

        if "FROM mcp.usage_reservations" in q and q.startswith("SELECT coalesce(sum"):
            aid = str(params[0])
            used = sum(
                (r["settled_amount"] if r["status"] == "settled" and r["settled_amount"] is not None else r["reserved_amount"])
                for r in self._db.reservations.values()
                if str(r["account_id"]) == aid and r["status"] in ("reserved", "settled")
            )
            return FakeCursorResult([{"used": used}])

        if q.startswith("INSERT INTO mcp.usage_reservations"):
            rid = uuid4()
            rec = {
                "id": rid,
                "account_id": params[0],
                "scan_id": params[1],
                "metric": "scan_count",
                "reserved_amount": params[2],
                "settled_amount": None,
                "status": "reserved",
                "created_at": datetime.now(timezone.utc),
            }
            self._db.reservations[str(rid)] = rec
            return FakeCursorResult([dict(rec)])

        if q.startswith("UPDATE mcp.usage_reservations SET status='settled'"):
            settled_amount, rid = params
            rec = self._db.reservations.get(str(rid))
            if rec and rec["status"] == "reserved":
                rec["status"] = "settled"
                rec["settled_amount"] = rec["reserved_amount"] if settled_amount is None else settled_amount
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.usage_reservations SET status='released'"):
            rid = params[0]
            rec = self._db.reservations.get(str(rid))
            if rec and rec["status"] == "reserved":
                rec["status"] = "released"
                rec["settled_amount"] = 0
            return FakeCursorResult()

        if q.startswith("SELECT count(*) AS n FROM mcp.scans WHERE account_id=%s AND kind IN ('github', 'sample') AND created_at>=current_date"):
            aid = str(params[0])
            n = sum(
                1
                for s in self._db.scans.values()
                if str(s["account_id"]) == aid and s["kind"] in ("github", "sample")
            )
            return FakeCursorResult([{"n": n}])

        if q.startswith("SELECT count(*) AS n FROM mcp.scans WHERE account_id=%s AND created_at>=current_date"):
            aid = str(params[0])
            n = sum(1 for s in self._db.scans.values() if str(s["account_id"]) == aid)
            return FakeCursorResult([{"n": n}])

        if q.startswith("SELECT count(*) AS n FROM mcp.scans WHERE account_id=%s AND kind <> 'desktop' AND status IN ('queued','fetching','analyzing')"):
            aid = str(params[0])
            n = sum(
                1
                for s in self._db.scans.values()
                if str(s["account_id"]) == aid and s["kind"] != "desktop" and s["status"] in ("queued", "fetching", "analyzing")
            )
            return FakeCursorResult([{"n": n}])

        if q.startswith("SELECT count(*) AS n FROM mcp.scans WHERE account_id=%s AND status IN ('queued','fetching','analyzing')"):
            aid = str(params[0])
            n = sum(1 for s in self._db.scans.values() if str(s["account_id"]) == aid and s["status"] in ("queued", "fetching", "analyzing"))
            return FakeCursorResult([{"n": n}])

        if q.startswith("SELECT count(*) AS n FROM mcp.scans WHERE kind <> 'desktop' AND status IN ('queued','fetching','analyzing')"):
            n = sum(1 for s in self._db.scans.values() if s["kind"] != "desktop" and s["status"] in ("queued", "fetching", "analyzing"))
            return FakeCursorResult([{"n": n}])

        if q.startswith("SELECT count(*) AS n FROM mcp.scans WHERE status IN ('queued','fetching','analyzing')"):
            n = sum(1 for s in self._db.scans.values() if s["status"] in ("queued", "fetching", "analyzing"))
            return FakeCursorResult([{"n": n}])

        if q.startswith("SELECT count(*) AS n FROM mcp.scans WHERE kind <> 'desktop' AND status='queued'"):
            n = sum(1 for s in self._db.scans.values() if s["kind"] != "desktop" and s["status"] == "queued")
            return FakeCursorResult([{"n": n}])

        if q.startswith("SELECT count(*) AS n FROM mcp.scans WHERE status='queued'"):
            n = sum(1 for s in self._db.scans.values() if s["status"] == "queued")
            return FakeCursorResult([{"n": n}])

        if q.startswith("SELECT f.device_id FROM mcp.desktop_folders f"):
            aid, folder_id = str(params[0]), str(params[1])
            now = datetime.now(timezone.utc)
            matching = []
            for folder in self._db.desktop_folders:
                if folder["folder_id"] != folder_id:
                    continue
                dev = self._db.desktop_devices.get(str(folder["device_id"]))
                if (
                    dev
                    and str(dev["account_id"]) == aid
                    and dev.get("revoked_at") is None
                    and dev["token_expires_at"] > now
                    and dev["last_seen_at"] > now - timedelta(minutes=2)
                ):
                    matching.append(dev)
            if not matching:
                return FakeCursorResult([])
            matching.sort(key=lambda d: d["last_seen_at"], reverse=True)
            return FakeCursorResult([{"device_id": matching[0]["id"]}])

        if q.startswith("SELECT count(*) AS n FROM mcp.desktop_jobs j JOIN mcp.scans s ON s.id=j.scan_id WHERE s.account_id=%s AND s.status IN ('queued','analyzing')"):
            aid = str(params[0])
            n = sum(
                1
                for j in self._db.desktop_jobs.values()
                if str(self._db.scans.get(str(j["scan_id"]), {}).get("account_id")) == aid
                and self._db.scans[str(j["scan_id"])]["status"] in ("queued", "analyzing")
            )
            return FakeCursorResult([{"n": n}])

        if q.startswith("INSERT INTO mcp.scans (account_id,kind,target,status,max_attempts)"):
            sid = uuid4()
            rec = {
                "id": sid,
                "account_id": params[0],
                "kind": "desktop",
                "target": params[1],
                "commit": None,
                "status": "queued",
                "error_code": None,
                "priority": 0,
                "attempts": 0,
                "max_attempts": 1,
                "lease_owner": None,
                "lease_expires_at": None,
                "heartbeat_at": None,
                "cancel_requested_at": None,
                "installation_id": None,
                "github_repo": None,
                "reservation_id": None,
                "created_at": datetime.now(timezone.utc),
                "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
            }
            self._db.scans[str(sid)] = rec
            return FakeCursorResult([{"id": sid}])

        if q.startswith("INSERT INTO mcp.desktop_jobs (scan_id,device_id,folder_id)"):
            sid = params[0]
            self._db.desktop_jobs[str(sid)] = {"scan_id": sid, "device_id": params[1], "folder_id": params[2]}
            return FakeCursorResult()

        if q.startswith("INSERT INTO mcp.scans (account_id, kind, target, reservation_id)"):
            sid = uuid4()
            rec = {
                "id": sid,
                "account_id": params[0],
                "kind": "sample",
                "target": params[1],
                "commit": None,
                "status": "queued",
                "error_code": None,
                "priority": 0,
                "attempts": 0,
                "max_attempts": 2,
                "lease_owner": None,
                "lease_expires_at": None,
                "heartbeat_at": None,
                "cancel_requested_at": None,
                "installation_id": None,
                "github_repo": None,
                "reservation_id": params[2],
                "created_at": datetime.now(timezone.utc),
                "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
            }
            self._db.scans[str(sid)] = rec
            if params[2] is not None and str(params[2]) in self._db.reservations:
                self._db.reservations[str(params[2])]["scan_id"] = sid
            return FakeCursorResult([{"id": sid}])

        if q.startswith("INSERT INTO mcp.scans (account_id, kind, target, commit, installation_id, github_repo, reservation_id)"):
            sid = uuid4()
            rec = {
                "id": sid,
                "account_id": params[0],
                "kind": "github",
                "target": params[1],
                "commit": params[2],
                "status": "queued",
                "error_code": None,
                "priority": 0,
                "attempts": 0,
                "max_attempts": 2,
                "lease_owner": None,
                "lease_expires_at": None,
                "heartbeat_at": None,
                "cancel_requested_at": None,
                "installation_id": params[3],
                "github_repo": params[4],
                "reservation_id": params[5],
                "created_at": datetime.now(timezone.utc),
                "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
            }
            self._db.scans[str(sid)] = rec
            if params[5] is not None and str(params[5]) in self._db.reservations:
                self._db.reservations[str(params[5])]["scan_id"] = sid
            return FakeCursorResult([{"id": sid}])

        if q.startswith("SELECT * FROM mcp.scans WHERE id=%s AND account_id=%s AND status<>'deleted'"):
            sid, aid = str(params[0]), str(params[1])
            rec = self._db.scans.get(sid)
            if rec and str(rec["account_id"]) == aid and rec["status"] != "deleted":
                return FakeCursorResult([dict(rec)])
            return FakeCursorResult([])

        if q.startswith("SELECT * FROM mcp.scans WHERE account_id=%s AND status<>'deleted' AND (kind<>'desktop' OR %s) ORDER BY created_at DESC LIMIT %s"):
            aid, allow_desktop, limit = str(params[0]), bool(params[1]), int(params[2])
            rows = [dict(s) for s in self._db.scans.values() if str(s["account_id"]) == aid and s["status"] != "deleted" and (s["kind"] != "desktop" or allow_desktop)]
            rows.sort(key=lambda r: r["created_at"], reverse=True)
            return FakeCursorResult(rows[:limit])

        if q.startswith("SELECT * FROM mcp.scan_results WHERE scan_id=%s"):
            res = self._db.results.get(str(params[0]))
            return FakeCursorResult([dict(res)] if res else [])

        if q.startswith("SELECT status FROM mcp.scans WHERE id=%s AND account_id=%s AND status <> 'deleted' FOR UPDATE"):
            sid, aid = str(params[0]), str(params[1])
            rec = self._db.scans.get(sid)
            if rec and str(rec["account_id"]) == aid and rec["status"] != "deleted":
                return FakeCursorResult([{"status": rec["status"]}])
            return FakeCursorResult([])

        if q.startswith("UPDATE mcp.scans SET status='canceled', error_code='canceled', cancel_requested_at=now(), finished_at=now() WHERE id=%s"):
            rec = self._db.scans.get(str(params[0]))
            if rec:
                rec["status"] = "canceled"
                rec["error_code"] = "canceled"
                rec["cancel_requested_at"] = datetime.now(timezone.utc)
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.scans SET cancel_requested_at=now() WHERE id=%s"):
            rec = self._db.scans.get(str(params[0]))
            if rec:
                rec["cancel_requested_at"] = datetime.now(timezone.utc)
            return FakeCursorResult()

        if q.startswith("DELETE FROM mcp.scans WHERE id=%s"):
            self._db.scans.pop(str(params[0]), None)
            self._db.results.pop(str(params[0]), None)
            return FakeCursorResult()

        if q.startswith("WITH active_counts AS"):
            max_active = int(params[0])
            active_counts: dict[str, int] = {}
            for s in self._db.scans.values():
                if s["status"] in ("fetching", "analyzing"):
                    aid = str(s["account_id"])
                    active_counts[aid] = active_counts.get(aid, 0) + 1
            candidates = [
                s for s in self._db.scans.values()
                if s["status"] == "queued"
                and s["kind"] != "desktop"
                and s["cancel_requested_at"] is None
                and active_counts.get(str(s["account_id"]), 0) < max_active
            ]
            if not candidates:
                return FakeCursorResult([])
            candidates.sort(key=lambda s: (active_counts.get(str(s["account_id"]), 0), -s["priority"], s["created_at"]))
            chosen = candidates[0]
            return FakeCursorResult([dict(chosen)])

        if q.startswith("UPDATE mcp.scans SET status='fetching', attempts=attempts + 1"):
            worker_id, lease_seconds, sid = params
            rec = self._db.scans.get(str(sid))
            if rec:
                rec["status"] = "fetching"
                rec["attempts"] += 1
                rec["lease_owner"] = worker_id
                rec["heartbeat_at"] = datetime.now(timezone.utc)
                rec["lease_expires_at"] = datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)
                return FakeCursorResult([dict(rec)])
            return FakeCursorResult([])

        if q.startswith("UPDATE mcp.scans SET heartbeat_at=now()"):
            lease_seconds, sid, worker_id = params
            rec = self._db.scans.get(str(sid))
            if rec and rec["lease_owner"] == worker_id and rec["status"] in ("fetching", "analyzing"):
                rec["heartbeat_at"] = datetime.now(timezone.utc)
                rec["lease_expires_at"] = datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)
                return FakeCursorResult([{"cancel_requested_at": rec["cancel_requested_at"]}])
            return FakeCursorResult([])

        if q.startswith("UPDATE mcp.scans SET commit=%s WHERE id=%s"):
            commit_sha, sid = params
            rec = self._db.scans.get(str(sid))
            if rec:
                rec["commit"] = commit_sha
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.scans SET status='analyzing'"):
            sid, worker_id = params
            rec = self._db.scans.get(str(sid))
            if rec and rec["lease_owner"] == worker_id and rec["status"] == "fetching" and rec["cancel_requested_at"] is None:
                rec["status"] = "analyzing"
                return FakeCursorResult([{"id": rec["id"]}])
            return FakeCursorResult([])

        if q.startswith("SELECT cancel_requested_at, lease_owner, status FROM mcp.scans WHERE id=%s FOR UPDATE"):
            rec = self._db.scans.get(str(params[0]))
            if rec:
                return FakeCursorResult([{
                    "cancel_requested_at": rec["cancel_requested_at"],
                    "lease_owner": rec["lease_owner"],
                    "status": rec["status"],
                }])
            return FakeCursorResult([])

        if q.startswith("INSERT INTO mcp.scan_results"):
            sid = str(params[0])
            self._db.results[sid] = {
                "scan_id": params[0],
                "summary": json.loads(params[1]),
                "findings": json.loads(params[2]),
                "coverage": json.loads(params[3]),
                "leads": json.loads(params[4]),
            }
            return FakeCursorResult()

        if q.startswith("SELECT id FROM mcp.scans WHERE status IN ('fetching','analyzing')"):
            rows = [{"id": s["id"]} for s in self._db.scans.values() if s["status"] in ("fetching", "analyzing")]
            return FakeCursorResult(rows)

        if q.startswith("UPDATE mcp.scans SET status='queued', error_code=NULL"):
            sid = params[1]
            rec = self._db.scans.get(str(sid))
            if rec:
                rec["status"] = "queued"
                rec["error_code"] = None
                rec["lease_owner"] = None
                rec["lease_expires_at"] = None
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.scans SET status='done'"):
            rec = self._db.scans.get(str(params[0]))
            if rec:
                rec["status"] = "done"
                rec["error_code"] = None
                rec["lease_owner"] = None
                rec["lease_expires_at"] = None
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.scans SET status='canceled', error_code='canceled'"):
            rec = self._db.scans.get(str(params[0]))
            if rec:
                rec["status"] = "canceled"
                rec["error_code"] = "canceled"
                rec["lease_owner"] = None
                rec["lease_expires_at"] = None
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.scans SET status='failed'"):
            code, sid = params
            rec = self._db.scans.get(str(sid))
            if rec:
                rec["status"] = "failed"
                rec["error_code"] = code
                rec["lease_owner"] = None
                rec["lease_expires_at"] = None
            return FakeCursorResult()

        if q.startswith("SELECT cancel_requested_at FROM mcp.scans WHERE id=%s"):
            rec = self._db.scans.get(str(params[0]))
            return FakeCursorResult([{"cancel_requested_at": rec["cancel_requested_at"]}] if rec else [])

        if q.startswith("INSERT INTO mcp.activity"):
            self._db.activity.append({"account_id": str(params[0]), "tool": params[1], "scan_kind": params[2], "outcome": params[3]})
            return FakeCursorResult()

        if q.startswith("SELECT id,label,status,created_at FROM mcp.accounts WHERE id=%s"):
            row = self._db.accounts.get(str(params[0]))
            return FakeCursorResult([dict(row)] if row else [])

        if q.startswith("SELECT given FROM mcp.consents"):
            return FakeCursorResult([{"given": False}])

        raise AssertionError(f"Unhandled fake SQL: {q}")


class FakeDB:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.accounts: dict[str, dict[str, Any]] = {}
        self.entitlements: dict[str, dict[str, Any]] = {}
        self.reservations: dict[str, dict[str, Any]] = {}
        self.scans: dict[str, dict[str, Any]] = {}
        self.results: dict[str, dict[str, Any]] = {}
        self.activity: list[dict[str, Any]] = []
        self.desktop_devices: dict[str, dict[str, Any]] = {}
        self.desktop_folders: list[dict[str, Any]] = []
        self.desktop_jobs: dict[str, dict[str, Any]] = {}

    def __call__(self):
        return FakeConn(self)

    def seed_account(self, *, plan_code: str = "pro", allow_github: bool = True, max_scans_per_day: int = 5, allow_gap_finder: bool = True) -> str:
        aid = str(uuid4())
        self.accounts[aid] = {"id": UUID(aid), "label": "test", "status": "active", "created_at": datetime.now(timezone.utc)}
        self.entitlements[aid] = {
            "account_id": UUID(aid),
            "plan_code": plan_code,
            "status": "active",
            "provider": "test",
            "external_ref": None,
            "max_scans_per_day": max_scans_per_day,
            "max_concurrent_scans": 2,
            "max_queued_scans": 5,
            "max_repo_mb": 500,
            "max_scan_seconds": 600,
            "allow_github_public": allow_github,
            "allow_github_private": allow_github,
            "allow_gap_finder": allow_gap_finder,
            "period_start": datetime.now(timezone.utc) - timedelta(days=1),
            "period_end": datetime.now(timezone.utc) + timedelta(days=30),
        }
        return aid


class FakeIdentityStore:
    def __init__(self, mapping: dict[tuple[str, str], str]) -> None:
        self._map = mapping

    def get_account_id(self, *, issuer: str, subject: str) -> str | None:
        return self._map.get((issuer, subject))


class FakeGrantStore:
    def __init__(self) -> None:
        self.grants: dict[tuple[str, int, str, str], InstallationGrant] = {}

    def get_grant(self, *, account_id: str, installation_id: int, owner: str, repo: str) -> InstallationGrant | None:
        return self.grants.get((account_id, installation_id, owner.lower(), repo.lower()))


class FakeResponse:
    def __init__(self, status_code: int, data: dict[str, Any]):
        self.status_code = status_code
        self._data = data

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise api_app.httpx.HTTPStatusError("err", request=None, response=self)


class FakeHTTP:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any] | None]] = []
        self.commit_sha = "a" * 40
        self.public_repos: set[tuple[str, str]] = set()

    def get(self, url: str, timeout: int = 10):
        self.calls.append((url, None))
        if url.endswith("/samples"):
            return FakeResponse(200, {"samples": ["python"]})
        if url.endswith("/data-status"):
            return FakeResponse(200, {"scanner_version": "0.1.0-test", "data_version": "v1", "service_version": "0.1.0"})
        return FakeResponse(404, {})

    def delete(self, url: str, timeout: int = 10):
        self.calls.append((url, {"method": "DELETE"}))
        return FakeResponse(200, {"deleted": True})

    def post(self, url: str, json: dict[str, Any] | None = None, timeout: int = 10):
        self.calls.append((url, json))
        if url.endswith("/check-public"):
            assert json is not None
            if (json["owner"], json["repo"]) in self.public_repos:
                return FakeResponse(200, {"public": True})
            return FakeResponse(404, {"detail": "repository_not_public"})
        if url.endswith("/copy-sample"):
            return FakeResponse(200, {"status": "copied"})
        if url.endswith("/fetch-github"):
            return FakeResponse(200, {"status": "fetched", "commit": self.commit_sha, "files": 3, "bytes": 120})
        if url.endswith("/scan"):
            return FakeResponse(
                200,
                {
                    "summary": {"files_seen": 1, "files_read": 1, "review": 1, "scanner_version": "0.1.0", "data_version": "v1"},
                    "findings": [
                        {
                            "id": "f1",
                            "triage": "review",
                            "severity": "high",
                            "algorithm": "MD5",
                            "evidence": "called",
                            "file": "app/\u202eevil.py",
                            "detail": "uses md5\x00\u2066override",
                        }
                    ],
                    "coverage": [{"file": "app/main.py", "status": "read"}],
                    "gaps": [{"file": "app/\u202eskip.py", "reason": "binary"}],
                    "leads": [],
                },
            )
        return FakeResponse(404, {})


@pytest.fixture
def hosted_env():
    priv, jwks = _make_rsa_pair()
    db = FakeDB()
    acct_a = db.seed_account(plan_code="pro", allow_github=True, max_scans_per_day=5, allow_gap_finder=True)
    acct_b = db.seed_account(plan_code="free", allow_github=False, max_scans_per_day=2, allow_gap_finder=False)
    grants = FakeGrantStore()
    grants.grants[(acct_a, 42, "acme", "secret-repo")] = InstallationGrant(
        account_id=acct_a,
        installation_id=42,
        status="active",
        permissions={"contents": "read", "metadata": "read"},
        repo_granted=True,
        last_verified_at=datetime.now(timezone.utc),
    )
    id_store = FakeIdentityStore({(ISSUER, SUB_A): acct_a, (ISSUER, SUB_B): acct_b})
    binder = SupabaseAccountBinder(
        issuer=ISSUER,
        jwks_cache=JWKSCache(static_jwks=jwks),
        identity_store=id_store,
    )
    res_cfg = ProtectedResourceConfig(
        resource=RESOURCE_URL,
        authorization_servers=(ISSUER,),
        scopes_supported=("openid", "email", "profile"),
        metadata_url=METADATA_URL,
    )
    fake_http = FakeHTTP()
    seen_tokens: list[tuple[int, str, str]] = []
    live_access: dict[tuple[str, int, str, str], bool] = {}

    def token_provider(inst_id: int, owner: str, repo: str) -> str:
        seen_tokens.append((inst_id, owner, repo))
        return "ghs_fake_ephemeral_token_for_test"

    class FakeGitHubService:
        def sync_user_installations(self, *, account_id: str) -> dict[str, int]:
            return {"installations_synced": 1, "repositories_synced": 1}

        def revalidate_repository_access(
            self, *, account_id: str, installation_id: int, owner: str, repo: str
        ) -> bool:
            grant = grants.grants.get((account_id, installation_id, owner, repo))
            return live_access.get((account_id, installation_id, owner, repo), True) and (
                grant is None or (grant.status == "active" and grant.repo_granted and grant.revoked_at is None)
            )

    prev = (
        api_app._state.allowed_hosts,
        api_app._state.resource_config,
        api_app._state.compat_resource_config,
        api_app._state.auth_mode,
        api_app._state.github_fetch_enabled,
        api_app._state.http_client,
    )
    api_app.configure_runtime(
        db_factory=db,
        auth_mode="supabase",
        allowed_hosts=(ALLOWED_HOST,),
        resource_config=res_cfg,
        compat_resource_config=None,
        supabase_binder=binder,
        grant_checker=DualAuthorizationChecker(grants),
        github_fetch_enabled=False,
        gap_finder_enabled=False,
        installation_token_provider=token_provider,
        github_service=FakeGitHubService(),
        http_client=fake_http,
        worker_id="test-worker",
    )
    # Reset rate-limit buckets between tests.
    api_app.calls.clear()
    api_app.bad_keys.clear()
    try:
        yield {
            "priv": priv,
            "db": db,
            "acct_a": acct_a,
            "acct_b": acct_b,
            "grants": grants,
            "http": fake_http,
            "seen_tokens": seen_tokens,
            "live_access": live_access,
        }
    finally:
        (
            api_app._state.allowed_hosts,
            api_app._state.resource_config,
            api_app._state.compat_resource_config,
            api_app._state.auth_mode,
            api_app._state.github_fetch_enabled,
            api_app._state.http_client,
        ) = prev


def _call_as(acct_id: str, scopes: frozenset[str], fn, *args, **kwargs):
    from mcp_api.oauth_metadata import AuthenticatedAccount
    from mcp_api.hosted_wiring import principal_context

    tok_a = api_app.account_context.set(acct_id)
    tok_p = principal_context.set(AuthenticatedAccount(account_id=acct_id, auth_method="supabase", scopes=scopes))
    try:
        return fn(*args, **kwargs)
    finally:
        principal_context.reset(tok_p)
        api_app.account_context.reset(tok_a)


def test_oauth_metadata_and_guard_challenges(hosted_env):
    client = TestClient(api_app.app)
    meta = client.get("/.well-known/oauth-protected-resource/mcp", headers={"host": ALLOWED_HOST})
    assert meta.status_code == 200
    body = meta.json()
    assert body["resource"] == RESOURCE_URL
    assert body["authorization_servers"] == [ISSUER]
    assert body["scopes_supported"] == ["openid", "email", "profile"]

    # Missing bearer token -> 401 with RFC 9728 WWW-Authenticate header.
    resp = client.get("/account", headers={"host": ALLOWED_HOST})
    assert resp.status_code == 401
    assert f'resource_metadata="{METADATA_URL}"' in resp.headers["www-authenticate"]

    # Unbound identity -> 401 invalid_token.
    unbound = _mint_jwt(hosted_env["priv"], sub=str(uuid4()))
    resp = client.get("/account", headers={"host": ALLOWED_HOST, "authorization": f"Bearer {unbound}"})
    assert resp.status_code == 401
    assert 'error="invalid_token"' in resp.headers["www-authenticate"]
    assert unbound not in resp.text

    # Valid bound Supabase token succeeds on /account.
    good = _mint_jwt(hosted_env["priv"], sub=SUB_A)
    resp = client.get("/account", headers={"host": ALLOWED_HOST, "authorization": f"Bearer {good}"})
    assert resp.status_code == 200
    assert resp.json()["id"] == hosted_env["acct_a"]


def test_public_github_scan_without_app_rechecks_access(hosted_env):
    api_app.configure_runtime(github_fetch_enabled=True)
    acct = hosted_env["acct_b"]
    http = hosted_env["http"]
    http.public_repos.add(("acme", "public-repo"))

    private = _call_as(acct, frozenset(), api_app.start_scan, "https://github.com/acme/private-repo")
    assert private["error"]["code"] == "repository_not_authorized"
    invalid_id = _call_as(acct, frozenset(), api_app.start_scan, "https://github.com/acme/public-repo", installation_id=0)
    assert invalid_id["error"]["code"] == "repository_not_authorized"

    queued = _call_as(acct, frozenset(), api_app.start_scan, "https://github.com/acme/public-repo")
    assert queued["status"] == "queued"
    scan_id = queued["scan_id"]
    assert hosted_env["db"].scans[scan_id]["installation_id"] is None
    assert api_app.process_one("public-worker") is True
    assert hosted_env["db"].scans[scan_id]["status"] == "done"
    assert hosted_env["seen_tokens"] == []
    fetch_calls = [payload for url, payload in http.calls if url.endswith("/fetch-github")]
    assert len(fetch_calls) == 1 and "token" not in fetch_calls[0]
    assert _call_as(acct, frozenset(), api_app.get_scan, scan_id)["status"] == "done"

    # A repository made private later must stop exposing its old results.
    http.public_repos.clear()
    assert _call_as(acct, frozenset(), api_app.get_scan, scan_id)["error"]["code"] == "repository_not_authorized"
    assert _call_as(acct, frozenset(), api_app.list_scans)["scans"] == []

    # Revocation between submission and worker start must stop the fetch.
    http.public_repos.add(("acme", "public-repo"))
    queued_again = _call_as(acct, frozenset(), api_app.start_scan, "https://github.com/acme/public-repo")
    http.public_repos.clear()
    assert api_app.process_one("public-worker-2") is True
    assert hosted_env["db"].scans[queued_again["scan_id"]]["status"] == "failed"
    assert len([url for url, _ in http.calls if url.endswith("/fetch-github")]) == 1


def test_end_to_end_github_auth_reservation_worker_and_revocation(hosted_env):
    acct_a = hosted_env["acct_a"]
    acct_b = hosted_env["acct_b"]
    db = hosted_env["db"]
    rw = frozenset()
    ro = frozenset()

    # Default fail-closed: GitHub scanning disabled.
    disabled = _call_as(acct_a, rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42)
    assert disabled["error"]["code"] == "github_fetch_disabled"
    assert "github" not in _call_as(acct_a, ro, api_app.data_status)["capabilities"]

    # Sample shortcut is rejected in hosted supabase mode.
    assert _call_as(acct_a, rw, api_app.start_scan, "sample:python")["error"]["code"] == "invalid_input"

    # Enable GitHub fetch in test runtime.
    api_app.configure_runtime(github_fetch_enabled=True)

    # Account B has no repository grant, regardless of its billing plan.
    no_ent = _call_as(acct_b, rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42)
    assert no_ent["error"]["code"] == "repository_not_authorized"

    # Account A submits an authorized GitHub scan without paid usage reservation.
    queued = _call_as(acct_a, rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42, ref="main")
    assert queued["status"] == "queued"
    scan_id = queued["scan_id"]
    assert len(db.reservations) == 0

    # Foreign account cannot inspect, cancel, or delete.
    assert _call_as(acct_b, ro, api_app.get_scan, scan_id)["error"]["code"] == "not_found"
    assert _call_as(acct_b, rw, api_app.cancel_scan, scan_id)["error"]["code"] == "not_found"
    assert _call_as(acct_b, rw, api_app.delete_scan, scan_id)["error"]["code"] == "not_found"

    # Worker processes the scan: calls /fetch-github and /scan.
    assert api_app.process_one("test-w1") is True
    assert db.scans[scan_id]["status"] == "done"
    assert db.scans[scan_id]["commit"] == "a" * 40
    assert len(db.reservations) == 0
    assert hosted_env["seen_tokens"] == [(42, "acme", "secret-repo")]
    fetch_calls = [payload for url, payload in hosted_env["http"].calls if url.endswith("/fetch-github")]
    assert len(fetch_calls) == 1
    assert fetch_calls[0]["owner"] == "acme"
    assert fetch_calls[0]["repo"] == "secret-repo"

    # Result reads work and sanitize control/bidi characters.
    findings = _call_as(acct_a, ro, api_app.list_findings, scan_id)
    assert findings["total"] == 1
    assert "\u202e" not in findings["findings"][0]["file"]
    assert "\u2066" not in findings["findings"][0]["untrusted_detail"]
    cov = _call_as(acct_a, ro, api_app.coverage_report, scan_id)
    assert "\u202e" not in cov["gaps"][0]["file"]

    # Gap finder stays strictly gated without private rules.
    assert _call_as(acct_a, ro, api_app.gap_finder, scan_id)["error"]["code"] == "not_available"
    assert _call_as(acct_b, ro, api_app.gap_finder, scan_id)["error"]["code"] == "not_found"

    # A GitHub-side revocation blocks results even while the stored grant is still active.
    live_key = (acct_a, 42, "acme", "secret-repo")
    hosted_env["live_access"][live_key] = False
    assert _call_as(acct_a, ro, api_app.get_scan, scan_id)["error"]["code"] == "github_access_revoked"
    hosted_env["live_access"][live_key] = True

    # Revoking GitHub App access immediately blocks reading stored results.
    hosted_env["grants"].grants[(acct_a, 42, "acme", "secret-repo")] = InstallationGrant(
        account_id=acct_a,
        installation_id=42,
        status="revoked",
        permissions={"contents": "read", "metadata": "read"},
        repo_granted=True,
        last_verified_at=datetime.now(timezone.utc),
        revoked_at=datetime.now(timezone.utc),
    )
    assert _call_as(acct_a, ro, api_app.get_scan, scan_id)["error"]["code"] == "github_access_revoked"
    assert _call_as(acct_a, ro, api_app.list_findings, scan_id)["error"]["code"] == "github_access_revoked"
    assert _call_as(acct_a, ro, api_app.coverage_report, scan_id)["error"]["code"] == "github_access_revoked"
    assert _call_as(acct_a, ro, api_app.list_scans)["scans"] == []


def test_revocation_before_worker_start_and_cancel_without_paid_reservation(hosted_env):
    api_app.configure_runtime(github_fetch_enabled=True)
    acct_a = hosted_env["acct_a"]
    db = hosted_env["db"]
    rw = frozenset({"mcp:read", "mcp:scan"})

    # Submit GitHub scan, then revoke BEFORE worker starts.
    q1 = _call_as(acct_a, rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42)
    scan1 = q1["scan_id"]
    hosted_env["grants"].grants[(acct_a, 42, "acme", "secret-repo")] = InstallationGrant(
        account_id=acct_a,
        installation_id=42,
        status="revoked",
        permissions={"contents": "read", "metadata": "read"},
        repo_granted=False,
        last_verified_at=datetime.now(timezone.utc),
        revoked_at=datetime.now(timezone.utc),
    )
    assert api_app.process_one("test-w1") is True
    assert db.scans[scan1]["status"] == "failed"
    assert db.scans[scan1]["error_code"] == "github_access_revoked"
    # No fetcher or analyzer calls were made.
    assert not any(url.endswith("/fetch-github") or url.endswith("/scan") for url, _ in hosted_env["http"].calls)
    assert not db.reservations

    # Submit another GitHub scan (with active grant) and cancel while queued -> immediately canceled.
    hosted_env["grants"].grants[(acct_a, 42, "acme", "secret-repo")] = InstallationGrant(
        account_id=acct_a,
        installation_id=42,
        status="active",
        permissions={"contents": "read", "metadata": "read"},
        repo_granted=True,
        last_verified_at=datetime.now(timezone.utc),
    )
    q2 = _call_as(acct_a, rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42)
    scan2 = q2["scan_id"]
    cancel_resp = _call_as(acct_a, rw, api_app.cancel_scan, scan2)
    assert cancel_resp["status"] == "canceled"
    assert not db.reservations


def test_fetcher_github_endpoint_fail_closed_and_ssrf(monkeypatch):
    monkeypatch.setenv("GITHUB_FETCH_ENABLED", "false")
    client = TestClient(fetcher_app.app)
    resp = client.post(
        "/fetch-github",
        json={"job_id": str(uuid4()), "owner": "acme", "repo": "demo", "commit_sha": "a" * 40},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"] == "github_fetch_disabled"

    # Even when enabled, non-public DNS resolution is blocked and job dir is not left behind.
    with tempfile.TemporaryDirectory() as tmp:
        monkeypatch.setenv("GITHUB_FETCH_ENABLED", "true")
        monkeypatch.setattr(fetcher_app, "WORK", Path(tmp))
        monkeypatch.setattr(
            fetcher_app.socket,
            "getaddrinfo",
            lambda *_a, **_kw: [(fetcher_app.socket.AF_INET, fetcher_app.socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
        )
        jid = str(uuid4())
        resp = client.post(
            "/fetch-github",
            json={"job_id": jid, "owner": "acme", "repo": "demo", "commit_sha": "a" * 40, "token": "ghs_secret"},
        )
        assert resp.status_code == 403
        assert resp.json()["detail"] == "ssrf_blocked"
        assert "ghs_secret" not in resp.text
        assert not (Path(tmp) / jid).exists()


def test_migration_and_dockerfiles_cover_new_modules():
    migration = (MCP_ROOT / "db" / "migrations" / "001_hybrid_mcp.sql").read_text(encoding="utf-8")
    for token in (
        "CREATE TABLE IF NOT EXISTS mcp.identities",
        "CREATE TABLE IF NOT EXISTS mcp.github_installations",
        "CREATE TABLE IF NOT EXISTS mcp.github_repo_grants",
        "CREATE TABLE IF NOT EXISTS mcp.entitlements",
        "CREATE TABLE IF NOT EXISTS mcp.usage_reservations",
        "CREATE OR REPLACE FUNCTION mcp.reap_expired_leases()",
        "GRANT SELECT ON mcp.entitlements TO api_app",
        "ADD COLUMN IF NOT EXISTS lease_owner",
        "ADD COLUMN IF NOT EXISTS cancel_requested_at",
    ):
        assert token in migration

    api_df = (MCP_ROOT / "services" / "api" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY services/api/mcp_api /app/mcp_api" in api_df
    fetcher_df = (MCP_ROOT / "services" / "fetcher" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY services/fetcher/mcp_fetcher /app/mcp_fetcher" in fetcher_df
    analyzer_df = (MCP_ROOT / "services" / "analyzer" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY services/analyzer/mcp_analyzer /app/mcp_analyzer" in analyzer_df


def test_dual_host_routing_browser_desktop_block_saturation_and_cleanup(hosted_env, monkeypatch):
    api_app.configure_runtime(
        github_fetch_enabled=True,
        allowed_hosts=("mcp.encrypp.com", "encrypp.com"),
        compat_resource_config=ProtectedResourceConfig(
            resource="https://encrypp.com/api/mcp",
            authorization_servers=(ISSUER,),
            scopes_supported=("openid", "email", "profile"),
            metadata_url="https://encrypp.com/.well-known/oauth-protected-resource/api/mcp",
        ),
        resource_config=ProtectedResourceConfig(
            resource="https://mcp.encrypp.com/mcp",
            authorization_servers=(ISSUER,),
            scopes_supported=("openid", "email", "profile"),
            metadata_url="https://mcp.encrypp.com/.well-known/oauth-protected-resource/mcp",
        ),
    )
    client = TestClient(api_app.app)

    # RFC 9728 discovery serves host-appropriate metadata without mixing endpoints.
    m_new = client.get("/.well-known/oauth-protected-resource/mcp", headers={"host": "mcp.encrypp.com"})
    assert m_new.status_code == 200
    assert m_new.json()["resource"] == "https://mcp.encrypp.com/mcp"
    m_compat = client.get("/.well-known/oauth-protected-resource/api/mcp", headers={"host": "encrypp.com"})
    assert m_compat.status_code == 200
    assert m_compat.json()["resource"] == "https://encrypp.com/api/mcp"

    # Unapproved host/origin is rejected cleanly.
    assert client.get("/.well-known/oauth-protected-resource/mcp", headers={"host": "evil.example"}).status_code == 403
    # Unauthenticated challenge cites matching resource metadata URL.
    c_new = client.post("/mcp", headers={"host": "mcp.encrypp.com"})
    assert c_new.status_code == 401
    assert "https://mcp.encrypp.com/.well-known/oauth-protected-resource/mcp" in c_new.headers["www-authenticate"]
    c_compat = client.post("/api/mcp", headers={"host": "encrypp.com"})
    assert c_compat.status_code == 401
    assert "https://encrypp.com/.well-known/oauth-protected-resource/api/mcp" in c_compat.headers["www-authenticate"]

    # Browser client calling desktop tools is blocked, and cross-account deletion is denied.
    acct_a = hosted_env["acct_a"]
    acct_b = hosted_env["acct_b"]
    ro_rw = frozenset({"mcp:read", "mcp:scan"})
    monkeypatch.setenv("MCP_DESKTOP_CLIENT_IDS", "desktop-approved")

    from mcp_api.oauth_metadata import AuthenticatedAccount
    tok = api_app.principal_context.set(AuthenticatedAccount(acct_a, "supabase", ro_rw, "browser-client"))
    acct_tok = api_app.account_context.set(acct_a)
    try:
        assert api_app.pair_desktop()["error"]["code"] == "desktop_client_required"
        assert api_app.start_local_scan("proj1")["error"]["code"] == "desktop_client_required"
    finally:
        api_app.account_context.reset(acct_tok)
        api_app.principal_context.reset(tok)

    # Queue saturation bound per account + cleanup on worker failure and delete_scan.
    monkeypatch.setattr(api_app, "MAX_PER_ACCOUNT_PENDING", 1)
    q_ok = _call_as(acct_a, ro_rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42)
    assert "scan_id" in q_ok
    q_full = _call_as(acct_a, ro_rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42)
    assert q_full["error"]["code"] == "queue_full"
    assert _state_counter_at_least(1)

    # Account B cannot delete Account A's scan.
    assert _call_as(acct_b, ro_rw, api_app.delete_scan, q_ok["scan_id"])["error"]["code"] == "not_found"

    # Worker failure triggers fetcher checkout cleanup DELETE /jobs/{id}.
    hosted_env["http"].public_repos.clear()
    # Force analyzer failure on next process_one.
    orig_post = hosted_env["http"].post

    def failing_post(url, json=None, timeout=10):
        if url.endswith("/scan"):
            raise api_app.httpx.HTTPError("boom")
        return orig_post(url, json=json, timeout=timeout)

    monkeypatch.setattr(hosted_env["http"], "post", failing_post)
    assert api_app.process_one("worker-crash-test") is True
    assert any(u.endswith(f"/jobs/{q_ok['scan_id']}") and body == {"method": "DELETE"} for u, body in hosted_env["http"].calls)


def _state_counter_at_least(minimum: int) -> bool:
    return int(api_app._state.scan_metrics["saturation_rejections_total"]) >= minimum


def test_desktop_local_scans_do_not_consume_cloud_daily_quota(hosted_env, monkeypatch):
    db = hosted_env["db"]
    acct_a = hosted_env["acct_a"]
    ro_rw = frozenset({"mcp:read", "mcp:scan"})
    monkeypatch.setenv("MCP_DESKTOP_CLIENT_IDS", "desktop-approved")
    monkeypatch.setattr(api_app, "MAX_PER_ACCOUNT_DAILY_SCANS", 25)
    api_app.configure_runtime(github_fetch_enabled=True)

    dev_id = uuid4()
    db.desktop_devices[str(dev_id)] = {
        "id": dev_id,
        "account_id": UUID(acct_a),
        "revoked_at": None,
        "token_expires_at": datetime.now(timezone.utc) + timedelta(hours=12),
        "last_seen_at": datetime.now(timezone.utc),
    }
    db.desktop_folders.append({"device_id": dev_id, "folder_id": "local_repo"})

    from mcp_api.oauth_metadata import AuthenticatedAccount

    for _ in range(30):
        prin_tok = api_app.principal_context.set(AuthenticatedAccount(acct_a, "supabase", ro_rw, "desktop-approved"))
        acct_tok = api_app.account_context.set(acct_a)
        try:
            started = api_app.start_local_scan("local_repo")
        finally:
            api_app.account_context.reset(acct_tok)
            api_app.principal_context.reset(prin_tok)
        assert "scan_id" in started, f"Unexpected local scan failure after >25 runs: {started}"
        db.scans[started["scan_id"]]["status"] = "done"

    # Cloud hosted daily allowance (25) must remain completely untouched after 30 desktop scans.
    hosted_res = _call_as(acct_a, ro_rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42)
    assert "scan_id" in hosted_res


def test_atomic_admission_multi_account_and_single_account_bursts(hosted_env, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    db = hosted_env["db"]
    api_app.configure_runtime(github_fetch_enabled=True)
    ro_rw = frozenset({"mcp:read", "mcp:scan"})

    # 1) Multi-account simultaneous burst: 25 distinct accounts submit at once against global bound=10.
    monkeypatch.setattr(api_app, "MAX_TOTAL_PENDING", 10)
    monkeypatch.setattr(api_app, "MAX_PER_ACCOUNT_PENDING", 2)
    monkeypatch.setattr(api_app, "MAX_PER_ACCOUNT_DAILY_SCANS", 25)
    accounts = [db.seed_account() for _ in range(25)]
    for aid in accounts:
        hosted_env["grants"].grants[(aid, 42, "acme", "secret-repo")] = InstallationGrant(
            account_id=aid,
            installation_id=42,
            status="active",
            permissions={"contents": "read", "metadata": "read"},
            repo_granted=True,
            last_verified_at=datetime.now(timezone.utc),
        )

    def submit_once(aid: str) -> dict[str, Any]:
        return _call_as(aid, ro_rw, api_app.start_scan, "https://github.com/acme/secret-repo", installation_id=42)

    with ThreadPoolExecutor(max_workers=25) as pool:
        multi_results = list(pool.map(submit_once, accounts))

    accepted = [r for r in multi_results if "scan_id" in r]
    rejected = [r for r in multi_results if r.get("error", {}).get("code") == "queue_full"]
    stored_pending = sum(
        1 for s in db.scans.values() if s["kind"] != "desktop" and s["status"] in ("queued", "fetching", "analyzing")
    )
    assert len(accepted) == 10
    assert len(rejected) == 15
    assert stored_pending == 10

    # Clear queue, then 2) Single-account simultaneous burst: 8 calls for 1 account against per-account bound=2.
    db.scans.clear()
    monkeypatch.setattr(api_app, "MAX_TOTAL_PENDING", 50)
    monkeypatch.setattr(api_app, "MAX_PER_ACCOUNT_PENDING", 2)
    single_acct = accounts[0]
    with ThreadPoolExecutor(max_workers=8) as pool:
        single_results = list(pool.map(lambda _: submit_once(single_acct), range(8)))

    s_accepted = [r for r in single_results if "scan_id" in r]
    s_rejected = [r for r in single_results if r.get("error", {}).get("code") == "queue_full"]
    assert len(s_accepted) == 2
    assert len(s_rejected) == 6
    assert sum(1 for s in db.scans.values() if str(s["account_id"]) == single_acct and s["status"] in ("queued", "fetching", "analyzing")) == 2


def test_dev_sample_fixture_and_jwks_override_fail_closed_in_production(hosted_env, monkeypatch):
    from mcp_api.config_validation import validate_startup_config

    monkeypatch.setenv("ENCRYPP_ENV", "production")
    monkeypatch.setenv("MCP_ALLOW_SAMPLE_FIXTURE_IN_DEV", "true")
    monkeypatch.setenv("SUPABASE_JWKS_URL", "http://disposable-idp:8080/.well-known/jwks.json")

    res = validate_startup_config(
        {
            "ENCRYPP_ENV": "production",
            "MCP_AUTH_MODE": "supabase",
            "MCP_ALLOWED_HOST": "mcp.encrypp.com",
            "MCP_RESOURCE_URL": "https://mcp.encrypp.com/mcp",
            "SUPABASE_PROJECT_URL": "https://abc.supabase.co",
            "SUPABASE_PUBLISHABLE_KEY": "sb_publishable_demo_key",
            "SUPABASE_AUDIENCE": "https://mcp.encrypp.com/mcp",
            "MCP_ALLOW_SAMPLE_FIXTURE_IN_DEV": "true",
            "SUPABASE_JWKS_URL": "http://disposable-idp:8080/.well-known/jwks.json",
        }
    )
    assert res["ok"] is False
    joined = " | ".join(res["errors"])
    assert "MCP_ALLOW_SAMPLE_FIXTURE_IN_DEV" in joined
    assert "SUPABASE_JWKS_URL" in joined

    acct_a = hosted_env["acct_a"]
    ro_rw = frozenset({"mcp:read", "mcp:scan"})
    denied = _call_as(acct_a, ro_rw, api_app.start_scan, "sample:python")
    assert denied["error"]["code"] == "invalid_input"


