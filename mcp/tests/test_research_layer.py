"""Focused tests for consent-based MCP research data layer, redaction, outbox, and isolation."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from typing import Any
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

MCP_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MCP_ROOT / "services" / "api"))
sys.path.insert(0, str(MCP_ROOT / "services" / "research_ingest"))

from mcp_api import app as api_app  # noqa: E402
from mcp_api.config_validation import validate_startup_config  # noqa: E402
from mcp_api.github_app import DualAuthorizationChecker, InstallationGrant  # noqa: E402
from mcp_api.jwks_cache import JWKSCache  # noqa: E402
from mcp_api.oauth_metadata import ProtectedResourceConfig, SupabaseAccountBinder  # noqa: E402
from mcp_api.research import (  # noqa: E402
    build_conversation_example_payload,
    build_detection_feedback_payload,
    canonical_payload_hash,
    flush_outbox_batch,
    pseudonymize_account_id,
    redact_research_text,
    scrub_research_value,
)
from mcp_research_ingest import app as ingest_app  # noqa: E402
from tests.test_hosted_e2e import FakeCursorResult, FakeDB as BaseFakeDB, FakeConn as BaseFakeConn, FakeGrantStore, FakeIdentityStore, ISSUER, SUB_A, SUB_B, _make_rsa_pair, _mint_jwt  # noqa: E402

ALLOWED_HOST = "127.0.0.1:8090"
RESOURCE_URL = "https://encrypp.test/api/mcp"
METADATA_URL = "https://encrypp.test/.well-known/oauth-protected-resource/api/mcp"


class ResearchFakeDB(BaseFakeDB):
    """Extends hosted FakeDB with consent/draft/outbox operational tables."""

    def __init__(self) -> None:
        super().__init__()
        self.consents: list[dict[str, Any]] = []
        self.drafts: dict[str, dict[str, Any]] = {}
        self.outbox: dict[str, dict[str, Any]] = {}
        self.activity: list[dict[str, Any]] = []
        self.activity_content: list[dict[str, Any]] = []

    def __call__(self):
        return ResearchFakeConn(self)


class ResearchFakeConn(BaseFakeConn):
    def __init__(self, db: ResearchFakeDB) -> None:
        super().__init__(db)

    def execute(self, sql: str, params=()):
        q = " ".join(sql.split())

        if q.startswith("INSERT INTO mcp.activity "):
            self._db.activity.append({
                "account_id": str(params[0]),
                "tool": params[1],
                "scan_kind": params[2],
                "outcome": params[3],
                "duration_ms": params[4],
                "in_bytes": params[5],
                "out_bytes": params[6],
                "counts": json.loads(params[7]),
            })
            return FakeCursorResult()

        if q.startswith("INSERT INTO mcp.consents"):
            given = bool(params[2]) if len(params) > 2 else ("'research',true" in q.lower())
            self._db.consents.append({
                "id": len(self._db.consents) + 1,
                "account_id": str(params[0]),
                "notice_version": params[1],
                "kind": "research",
                "given": given,
                "at": datetime.now(timezone.utc),
            })
            return FakeCursorResult()

        if "FROM mcp.consents WHERE account_id=%s AND kind='research'" in q:
            aid = str(params[0])
            rows = [c for c in self._db.consents if c["account_id"] == aid and c["kind"] == "research"]
            return FakeCursorResult([rows[-1]] if rows else [])

        if q.startswith("SELECT count(*) AS n FROM mcp.research_outbox WHERE status='pending'"):
            return FakeCursorResult([{"n": sum(1 for r in self._db.outbox.values() if r["status"] == "pending")}])

        if "oldest_queued_seconds" in q:
            return FakeCursorResult([{
                "queued": 0, "fetching": 0, "analyzing": 0, "done": 0, "failed": 0, "canceled": 0,
                "expired_leases": 0, "oldest_queued_seconds": 0,
            }])

        if q.startswith("SELECT count(*) FILTER (WHERE status='pending') AS pending"):
            p = sum(1 for r in self._db.outbox.values() if r["status"] == "pending")
            f = sum(1 for r in self._db.outbox.values() if r["status"] == "failed")
            return FakeCursorResult([{"pending": p, "failed": f}])

        if q.startswith("INSERT INTO mcp.research_outbox"):
            idem, aid, kind, payload_str = params
            for r in self._db.outbox.values():
                if r["idempotency_key"] == idem:
                    return FakeCursorResult([])
            oid = uuid4()
            self._db.outbox[str(oid)] = {
                "id": oid,
                "idempotency_key": idem,
                "account_id": str(aid) if aid else None,
                "event_kind": kind,
                "payload": json.loads(payload_str),
                "status": "pending",
                "attempts": 0,
                "max_attempts": 6,
                "next_attempt_at": datetime.now(timezone.utc),
                "last_error": None,
                "created_at": datetime.now(timezone.utc),
                "delivered_at": None,
            }
            return FakeCursorResult([{"id": oid}])

        if q.startswith("SELECT id, idempotency_key, event_kind, payload, attempts, max_attempts FROM mcp.research_outbox"):
            limit = int(params[0])
            now = datetime.now(timezone.utc)
            due = [dict(r) for r in self._db.outbox.values() if r["status"] == "pending" and r["next_attempt_at"] <= now]
            due.sort(key=lambda r: r["created_at"])
            return FakeCursorResult(due[:limit])

        if q.startswith("UPDATE mcp.research_outbox SET status='delivered'"):
            rec = self._db.outbox.get(str(params[0]))
            if rec:
                rec["status"] = "delivered"
                rec["delivered_at"] = datetime.now(timezone.utc)
                rec["last_error"] = None
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.research_outbox SET status='failed'"):
            attempts, err, oid = params
            rec = self._db.outbox.get(str(oid))
            if rec:
                rec["status"] = "failed"
                rec["attempts"] = attempts
                rec["last_error"] = err
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.research_outbox SET status='pending'"):
            attempts, err, backoff, oid = params
            rec = self._db.outbox.get(str(oid))
            if rec:
                rec["status"] = "pending"
                rec["attempts"] = attempts
                rec["last_error"] = err
                rec["next_attempt_at"] = datetime.now(timezone.utc) + timedelta(seconds=backoff)
            return FakeCursorResult()

        if q.startswith("DELETE FROM mcp.research_outbox WHERE account_id=%s AND idempotency_key=%s"):
            aid, idem = str(params[0]), params[1]
            for oid in [k for k, v in self._db.outbox.items() if v["account_id"] == aid and v["idempotency_key"] == idem]:
                self._db.outbox.pop(oid, None)
            return FakeCursorResult()

        if q.startswith("DELETE FROM mcp.research_outbox WHERE account_id=%s AND event_kind <> 'delete_actor_data'"):
            aid = str(params[0])
            for oid in [k for k, v in self._db.outbox.items() if v["account_id"] == aid and v["event_kind"] != "delete_actor_data"]:
                self._db.outbox.pop(oid, None)
            return FakeCursorResult()

        if q.startswith("INSERT INTO mcp.research_drafts"):
            did = uuid4()
            rec = {
                "id": did,
                "account_id": str(params[0]),
                "submission_type": params[1],
                "consent_version": params[2],
                "provenance": params[3],
                "scan_id": params[4],
                "finding_id": params[5],
                "contains_code_context": bool(params[6]),
                "contains_repo_detail": bool(params[7]),
                "payload": json.loads(params[8]),
                "payload_sha256": params[9],
                "status": "pending",
                "created_at": datetime.now(timezone.utc),
                "expires_at": datetime.now(timezone.utc) + timedelta(minutes=30),
                "confirmed_at": None,
            }
            self._db.drafts[str(did)] = rec
            return FakeCursorResult([{"id": did, "expires_at": rec["expires_at"]}])

        if q.startswith("SELECT id, submission_type, consent_version"):
            aid = str(params[0])
            now = datetime.now(timezone.utc)
            rows = [dict(r) for r in self._db.drafts.values() if r["account_id"] == aid and r["status"] == "pending" and r["expires_at"] > now]
            rows.sort(key=lambda r: r["created_at"], reverse=True)
            return FakeCursorResult(rows[:50])

        if q.startswith("SELECT * FROM mcp.research_drafts WHERE id=%s AND account_id=%s AND status='pending'"):
            did, aid = str(params[0]), str(params[1])
            rec = self._db.drafts.get(did)
            now = datetime.now(timezone.utc)
            if rec and rec["account_id"] == aid and rec["status"] == "pending" and rec["expires_at"] > now:
                return FakeCursorResult([dict(rec)])
            return FakeCursorResult([])

        if q.startswith("UPDATE mcp.research_drafts SET status='canceled'"):
            aid = str(params[0])
            for r in self._db.drafts.values():
                if r["account_id"] == aid and r["status"] == "pending":
                    r["status"] = "canceled"
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.research_drafts SET status='confirmed'"):
            rec = self._db.drafts.get(str(params[0]))
            if rec:
                rec["status"] = "confirmed"
                rec["confirmed_at"] = datetime.now(timezone.utc)
                rec["payload"] = {}
            return FakeCursorResult()

        if q.startswith("DELETE FROM mcp.research_drafts WHERE id=%s AND account_id=%s RETURNING id"):
            did, aid = str(params[0]), str(params[1])
            rec = self._db.drafts.get(did)
            if rec and rec["account_id"] == aid:
                self._db.drafts.pop(did, None)
                return FakeCursorResult([{"id": UUID(did)}])
            return FakeCursorResult([])

        if q.startswith("DELETE FROM mcp.research_drafts WHERE account_id=%s"):
            aid = str(params[0])
            for did in [k for k, v in self._db.drafts.items() if v["account_id"] == aid]:
                self._db.drafts.pop(did, None)
            return FakeCursorResult()

        if q.startswith("DELETE FROM mcp.accounts WHERE id=%s"):
            self._db.accounts.pop(str(params[0]), None)
            return FakeCursorResult()

        if q.startswith("UPDATE mcp.scans SET status=CASE") or q.startswith("UPDATE mcp.usage_reservations r SET status='released'"):
            return FakeCursorResult()

        if "mcp.reap_expired_leases()" in q:
            return FakeCursorResult([{"n": 0}])

        if "mcp.purge_expired()" in q:
            return FakeCursorResult()

        return super().execute(sql, params)


class FakeResearchStore:
    """In-memory stand-in for private research-db backing research_ingest."""

    def __init__(self) -> None:
        self.consents: list[dict[str, Any]] = []
        self.lookup_events: dict[str, dict[str, Any]] = {}
        self.filter_receipts: dict[str, str] = {}
        self.filter_usage: dict[tuple, dict[str, Any]] = {}
        self.submissions: dict[str, dict[str, Any]] = {}


class FakeResearchConn:
    def __init__(self, store: FakeResearchStore) -> None:
        self._s = store

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, sql: str, params=()):
        q = " ".join(sql.split())
        if q.startswith("SELECT 1"):
            return FakeCursorResult([{"?column?": 1}])
        if q.startswith("INSERT INTO research.consents"):
            self._s.consents.append({"research_actor_id": params[0], "consent_version": params[1], "at": params[2]})
            return FakeCursorResult()
        if q.startswith("INSERT INTO research.lookup_events"):
            idem = params[0]
            if idem in self._s.lookup_events:
                return FakeCursorResult([])
            row = {
                "id": uuid4(),
                "idempotency_key": idem,
                "research_actor_id": params[1],
                "sanitized_term": params[2],
                "normalized_term": params[3],
                "matched": params[4],
                "matched_algorithm_id": params[5],
                "metadata": json.loads(params[6]),
                "consent_version": params[7],
                "consented_at": params[8],
                "provenance": params[9],
                "expires_at": datetime.now(timezone.utc) + timedelta(days=90),
            }
            self._s.lookup_events[idem] = row
            return FakeCursorResult([{"id": row["id"]}])
        if q.startswith("INSERT INTO research.finding_filter_receipts"):
            idem, aid, _day = params
            if idem in self._s.filter_receipts:
                return FakeCursorResult([])
            self._s.filter_receipts[idem] = aid
            return FakeCursorResult([{"idempotency_key": idem}])
        if q.startswith("INSERT INTO research.finding_filter_usage"):
            key = (params[0], params[1], params[2], params[3], params[4], params[5])
            cur = self._s.filter_usage.get(key)
            if cur is None:
                self._s.filter_usage[key] = {
                    "call_count": 1,
                    "total_matches_sum": params[6],
                    "returned_count_sum": params[7],
                    "expires_at": datetime.now(timezone.utc) + timedelta(days=90),
                }
            else:
                cur["call_count"] += 1
                cur["total_matches_sum"] += params[6]
                cur["returned_count_sum"] += params[7]
            return FakeCursorResult()
        if q.startswith("INSERT INTO research.submissions"):
            idem = params[1]
            if idem in self._s.submissions:
                return FakeCursorResult([])
            sid = str(params[0])
            self._s.submissions[idem] = {
                "submission_id": params[0],
                "idempotency_key": idem,
                "research_actor_id": params[2],
                "submission_type": params[3],
                "consent_version": params[4],
                "consented_at": params[5],
                "provenance": params[6],
                "scan_id": params[7],
                "finding_id": params[8],
                "review_status": "unverified",
                "code_context_approved": bool(params[9]),
                "payload_sha256": params[10],
                "payload": json.loads(params[11]),
                "created_at": datetime.now(timezone.utc),
                "expires_at": datetime.fromisoformat(params[12]),
            }
            return FakeCursorResult([{"submission_id": UUID(sid)}])
        if q.startswith("SELECT submission_id, submission_type"):
            aid = params[0]
            rows = [dict(r) for r in self._s.submissions.values() if r["research_actor_id"] == aid]
            return FakeCursorResult(rows)
        if q.startswith("DELETE FROM research.submissions WHERE submission_id=%s AND research_actor_id=%s"):
            sid, aid = params
            for k in [k for k, v in self._s.submissions.items() if v["submission_id"] == sid and v["research_actor_id"] == aid]:
                self._s.submissions.pop(k)
                return FakeCursorResult([{"submission_id": sid}])
            return FakeCursorResult([])
        if q.startswith("SELECT research.delete_actor_data(%s)"):
            aid = params[0]
            removed = 0
            for k in [k for k, v in self._s.lookup_events.items() if v["research_actor_id"] == aid]:
                self._s.lookup_events.pop(k)
                removed += 1
            for k in [k for k, v in self._s.filter_receipts.items() if v == aid]:
                self._s.filter_receipts.pop(k)
                removed += 1
            for k in [k for k, v in self._s.submissions.items() if v["research_actor_id"] == aid]:
                self._s.submissions.pop(k)
                removed += 1
            before = len(self._s.consents)
            self._s.consents = [c for c in self._s.consents if c["research_actor_id"] != aid]
            removed += before - len(self._s.consents)
            return FakeCursorResult([{"n": removed}])
        if q.startswith("SELECT research.purge_expired()"):
            now = datetime.now(timezone.utc)
            removed = 0
            for d in (self._s.lookup_events, self._s.submissions):
                for k in [k for k, v in list(d.items()) if v["expires_at"] < now]:
                    d.pop(k)
                    removed += 1
            for k in [k for k, v in list(self._s.filter_usage.items()) if v["expires_at"] < now]:
                self._s.filter_usage.pop(k)
                removed += 1
            return FakeCursorResult([{"n": removed}])
        raise AssertionError(f"Unhandled research SQL: {q}")


class _BridgeHttpClient:
    def __init__(self, ingest_client: TestClient, fail_ingest: bool = False) -> None:
        self.ingest_client = ingest_client
        self.fail_ingest = fail_ingest

    def post(self, url: str, **kwargs):
        if url.endswith("/lookup"):
            name = (kwargs.get("json") or {}).get("name", "")
            req = httpx.Request("POST", url)
            if name.lower() == "aes":
                return httpx.Response(200, json={"found": True, "id": "aes", "type": "cipher", "quantum": "weak"}, request=req)
            return httpx.Response(200, json={"found": False}, request=req)
        if url.startswith("http://research-ingest:8080/"):
            if self.fail_ingest:
                raise httpx.ConnectError("research-ingest unreachable")
            path = "/" + url.split("http://research-ingest:8080/", 1)[1]
            return self.ingest_client.post(path, headers=kwargs.get("headers"), json=kwargs.get("json"))
        raise AssertionError(f"Unexpected POST {url}")

    def get(self, url: str, **kwargs):
        if url.endswith("/data-status"):
            return httpx.Response(
                200,
                json={"scanner_version": "0.9.0", "data_version": "2026.12.2"},
                request=httpx.Request("GET", url),
            )
        if url.startswith("http://research-ingest:8080/"):
            if self.fail_ingest:
                raise httpx.ConnectError("research-ingest unreachable")
            path = "/" + url.split("http://research-ingest:8080/", 1)[1]
            return self.ingest_client.get(path, headers=kwargs.get("headers"), params=kwargs.get("params"))
        raise AssertionError(f"Unexpected GET {url}")


def _mcp_call(client: TestClient, token: str, tool_name: str, args: dict[str, Any], *, path: str = "/api/mcp") -> dict[str, Any]:
    r = client.post(
        path,
        headers={
            "host": ALLOWED_HOST,
            "authorization": f"Bearer {token}",
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": "2026-07-28",
            "mcp-method": "tools/call",
            "mcp-name": tool_name,
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": args,
                "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}},
            },
        },
    )
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    return res.get("structuredContent") or json.loads(res["content"][0]["text"])


@pytest.fixture(scope="module")
def app_client():
    # StreamableHTTPSessionManager.run() can only be entered once per server instance.
    saved_db = api_app._state.db_factory
    bootstrap_db = ResearchFakeDB()
    api_app.configure_runtime(db_factory=bootstrap_db)
    try:
        with TestClient(api_app.app) as client:
            yield client
    finally:
        api_app.configure_runtime(db_factory=saved_db)


@pytest.fixture
def env_clients(monkeypatch, app_client):
    monkeypatch.setenv("ENCRYPP_ENV", "local")
    monkeypatch.setenv("MCP_RESOURCE_URL", RESOURCE_URL)
    db = ResearchFakeDB()
    acct_a = db.seed_account(plan_code="pro", allow_github=True, max_scans_per_day=5, allow_gap_finder=True)
    acct_b = db.seed_account(plan_code="free", allow_github=False, max_scans_per_day=2, allow_gap_finder=False)
    rstore = FakeResearchStore()
    priv, jwks = _make_rsa_pair()
    grant_store = FakeGrantStore()
    grant_store.grants[(acct_a, 42, "acme", "priv-repo")] = InstallationGrant(
        account_id=acct_a,
        installation_id=42,
        status="active",
        permissions={"contents": "read", "metadata": "read"},
        repo_granted=True,
        last_verified_at=datetime.now(timezone.utc),
    )

    class _FakeGitHubSvc:
        def __init__(self) -> None:
            self.allowed = True

        def revalidate_repository_access(self, **_kwargs) -> bool:
            return self.allowed

    gh_svc = _FakeGitHubSvc()

    ingest_app.configure_runtime(
        db_factory=lambda: FakeResearchConn(rstore),
        ingest_token="ingest-secret-token-value",
    )
    ingest_client = TestClient(ingest_app.app)
    bridge = _BridgeHttpClient(ingest_client)

    binder = SupabaseAccountBinder(
        issuer=ISSUER,
        jwks_cache=JWKSCache(static_jwks=jwks),
        identity_store=FakeIdentityStore({(ISSUER, SUB_A): acct_a, (ISSUER, SUB_B): acct_b}),
    )
    saved = {
        "db_factory": api_app._state.db_factory,
        "auth_mode": api_app._state.auth_mode,
        "resource_config": api_app._state.resource_config,
        "supabase_binder": api_app._state.supabase_binder,
        "github_fetch_enabled": api_app._state.github_fetch_enabled,
        "research_enabled": api_app._state.research_enabled,
        "research_ingest_url": api_app._state.research_ingest_url,
        "research_ingest_token": api_app._state.research_ingest_token,
        "research_pseudonym_salt": api_app._state.research_pseudonym_salt,
        "http_client": api_app._state.http_client,
        "grant_checker": api_app._state.grant_checker,
        "github_service": api_app._state.github_service,
    }
    api_app.configure_runtime(
        db_factory=db,
        auth_mode="supabase",
        resource_config=ProtectedResourceConfig(
            resource=RESOURCE_URL,
            authorization_servers=(ISSUER,),
            metadata_url=METADATA_URL,
        ),
        supabase_binder=binder,
        github_fetch_enabled=True,
        research_enabled=True,
        research_ingest_url="http://research-ingest:8080",
        research_ingest_token="ingest-secret-token-value",
        research_pseudonym_salt="pseudonym-salt-for-tests",
        http_client=bridge,
        grant_checker=DualAuthorizationChecker(grant_store),
        github_service=gh_svc,
    )
    api_app._state.research_metrics = api_app.ResearchMetrics()
    api_app.calls.clear()
    api_app.bad_keys.clear()
    try:
        yield {
            "client": app_client,
            "db": db,
            "acct_a": acct_a,
            "acct_b": acct_b,
            "rstore": rstore,
            "bridge": bridge,
            "ingest_client": ingest_client,
            "gh_svc": gh_svc,
            "token_a": _mint_jwt(priv, sub=SUB_A),
            "token_b": _mint_jwt(priv, sub=SUB_B),
        }
    finally:
        api_app.configure_runtime(**saved)


def test_config_validation_research_fail_closed(tmp_path: Path) -> None:
    assert validate_startup_config({"RESEARCH_ENABLED": "true"})["ok"] is False
    tok = tmp_path / "tok"
    salt = tmp_path / "salt"
    tok.write_text("ingest-tok", encoding="ascii")
    salt.write_text("salt-val", encoding="ascii")
    cfg = validate_startup_config({
        "RESEARCH_ENABLED": "true",
        "RESEARCH_INGEST_URL": "http://research-ingest:8080",
        "RESEARCH_INGEST_TOKEN_FILE": str(tok),
        "RESEARCH_PSEUDONYM_SALT_FILE": str(salt),
    })
    assert cfg["ok"] is True
    assert cfg["research_enabled"] is True


def test_disabled_research_mode_records_nothing_and_denies_routes(env_clients) -> None:
    api_app.configure_runtime(research_enabled=False)
    c, tok_a = env_clients["client"], env_clients["token_a"]
    assert c.get("/research/consent", headers={"host": ALLOWED_HOST, "authorization": f"Bearer {tok_a}"}).status_code == 404
    assert _mcp_call(c, tok_a, "lookup_algorithm", {"name": "AES"})["found"] is True
    assert _mcp_call(c, tok_a, "submit_detection_feedback", {"label": "false_positive"})["error"]["code"] == "not_available"
    assert _mcp_call(c, tok_a, "submit_conversation_example", {"prompt": "hi"})["error"]["code"] == "not_available"
    assert len(env_clients["db"].outbox) == 0


def test_lookup_events_finding_filter_aggregation_and_idempotency(env_clients) -> None:
    c, db, acct_a, rstore, tok_a = env_clients["client"], env_clients["db"], env_clients["acct_a"], env_clients["rstore"], env_clients["token_a"]

    # Seed a completed scan for Account A
    sid = uuid4()
    db.scans[str(sid)] = {
        "id": sid, "account_id": UUID(acct_a), "kind": "github",
        "target": "https://github.com/acme/priv-repo", "commit": "a" * 40,
        "status": "done", "error_code": None, "installation_id": 42, "github_repo": "acme/priv-repo",
        "created_at": datetime.now(timezone.utc), "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
    }
    db.results[str(sid)] = {
        "scan_id": sid,
        "summary": {"files_seen": 2, "review": 1, "background": 0, "scanner_version": "0.9.0", "data_version": "2026.12.2"},
        "findings": [{
            "id": "f-1", "rule": "weak.md5", "triage": "review", "severity": "high", "confidence": "high",
            "evidence": "called", "status": "weak", "algorithm": "MD5", "file": "src/auth/hash.py", "line": 12,
            "detail": "Bearer " + "ghp_" + "1234567890abcdefghijklmnop",
        }],
        "coverage": {"files": [{"file": "src/auth/hash.py", "status": "read"}], "gaps": []},
        "leads": [],
    }

    assert _mcp_call(c, tok_a, "lookup_algorithm", {"name": "AES"})["found"] is True
    assert _mcp_call(c, tok_a, "lookup_algorithm", {"name": "NoSuchAlgXYZ"})["found"] is False
    listed = _mcp_call(c, tok_a, "list_findings", {"scan_id": str(sid), "triage": "review", "min_severity": "medium", "algorithm": "MD5"})
    assert listed["total"] == 1

    # Ordinary MCP calls do NOT store prompts, raw code, or activity_content
    assert env_clients["db"].activity_content == []
    for act in env_clients["db"].activity:
        assert act["counts"] == {}

    # Simulate duplicate delivery before status updated, then normal flush
    pending_before = [dict(r) for r in db.outbox.values()]
    assert len(pending_before) == 3
    res1 = flush_outbox_batch(
        api_app._state.db_factory,
        http_client=env_clients["bridge"],
        ingest_url="http://research-ingest:8080",
        ingest_token="ingest-secret-token-value",
        metrics=api_app._state.research_metrics,
    )
    assert res1["delivered"] == 3
    # Duplicate HTTP delivery of same idempotency_key must deduplicate in research_ingest
    dup = env_clients["bridge"].post(
        "http://research-ingest:8080/v1/ingest",
        headers={"Authorization": "Bearer ingest-secret-token-value"},
        json={"idempotency_key": pending_before[2]["idempotency_key"], "event_kind": pending_before[2]["event_kind"], "payload": pending_before[2]["payload"]},
    )
    assert dup.status_code == 200 and dup.json()["deduplicated"] is True

    assert len(rstore.lookup_events) == 2
    terms = {ev["normalized_term"]: ev for ev in rstore.lookup_events.values()}
    assert terms["aes"]["matched"] is True and terms["aes"]["matched_algorithm_id"] == "aes"
    assert terms["nosuchalgxyz"]["matched"] is False and terms["nosuchalgxyz"]["matched_algorithm_id"] is None

    # Filter usage stored without repo slug or file path
    assert len(rstore.filter_usage) == 1
    agg = next(iter(rstore.filter_usage.values()))
    assert agg["call_count"] == 1 and agg["total_matches_sum"] == 1 and agg["returned_count_sum"] == 1
    assert "priv-repo" not in json.dumps(list(rstore.filter_usage.keys()))


def test_bounds_and_redaction_controls() -> None:
    secret_text = (
        "token=" + "ghp_" + "1234567890abcdefghijklmnop "
        "stripe=" + "sk_live_" + "1234567890abcdefghij "
        "url=https://alice:topsecret@example.com/repo "
        "-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----"
    )
    cleaned = redact_research_text(secret_text, limit=500)
    for leaked in ("ghp_123456", "sk_live_123456", "topsecret", "BEGIN PRIVATE KEY"):
        assert leaked not in cleaned

    scrubbed = scrub_research_value({"authorization": "Bearer abc", "nested": {"api_key": "secret-val", "ok": "AES-256"}})
    assert scrubbed["authorization"] == "[REDACTED]"
    assert scrubbed["nested"]["api_key"] == "[REDACTED]"
    assert scrubbed["nested"]["ok"] == "AES-256"

    with pytest.raises(ValueError):
        build_detection_feedback_payload(label="bad_label", scan_row=None, result_row=None)
    with pytest.raises(ValueError):
        build_detection_feedback_payload(label="false_positive", scan_row=None, result_row=None, code_context="x" * 5000)
    with pytest.raises(ValueError):
        build_conversation_example_payload(prompt="p" * 9000)


def test_outage_tolerance_retries_and_metrics(env_clients) -> None:
    c, db, rstore, tok_a = env_clients["client"], env_clients["db"], env_clients["rstore"], env_clients["token_a"]
    env_clients["bridge"].fail_ingest = True

    # Lookup still works even when research-ingest is completely unreachable!
    ans = _mcp_call(c, tok_a, "lookup_algorithm", {"name": "AES"})
    assert ans["found"] is True

    res = flush_outbox_batch(
        api_app._state.db_factory,
        http_client=env_clients["bridge"],
        ingest_url="http://research-ingest:8080",
        ingest_token="ingest-secret-token-value",
        metrics=api_app._state.research_metrics,
    )
    assert res["delivered"] == 0 and res["failed"] == 1

    m = c.get("/metrics", headers={"host": ALLOWED_HOST})
    assert m.status_code == 200
    body = m.json()
    assert body["research_enabled"] is True
    assert body["research_outbox"]["pending"] == 1
    assert body["research_outbox"]["failures_total"] >= 1

    # Recover and fast-forward retry window
    env_clients["bridge"].fail_ingest = False
    for row in db.outbox.values():
        row["next_attempt_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
    res2 = flush_outbox_batch(
        api_app._state.db_factory,
        http_client=env_clients["bridge"],
        ingest_url="http://research-ingest:8080",
        ingest_token="ingest-secret-token-value",
        metrics=api_app._state.research_metrics,
    )
    assert res2["delivered"] == 1
    assert len(rstore.lookup_events) == 1


def test_exact_payload_confirmation_cross_account_withdrawal_revocation_and_retention(env_clients) -> None:
    c, db, acct_a, rstore, tok_a, tok_b = env_clients["client"], env_clients["db"], env_clients["acct_a"], env_clients["rstore"], env_clients["token_a"], env_clients["token_b"]
    h_a = {"host": ALLOWED_HOST, "authorization": f"Bearer {tok_a}"}
    h_b = {"host": ALLOWED_HOST, "authorization": f"Bearer {tok_b}"}

    sid = uuid4()
    db.scans[str(sid)] = {
        "id": sid, "account_id": UUID(acct_a), "kind": "github",
        "target": "https://github.com/acme/priv-repo", "commit": "a" * 40,
        "status": "done", "error_code": None, "installation_id": 42, "github_repo": "acme/priv-repo",
        "created_at": datetime.now(timezone.utc), "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
    }
    db.results[str(sid)] = {
        "scan_id": sid,
        "summary": {"files_seen": 1, "review": 1, "background": 0, "scanner_version": "0.9.0", "data_version": "2026.12.2"},
        "findings": [{
            "id": "f-99", "rule": "weak.sha1", "triage": "review", "severity": "medium", "confidence": "high",
            "evidence": "called", "status": "weak", "algorithm": "SHA-1", "file": "pkg/hmac.go", "line": 44,
        }],
        "coverage": {"files": [{"file": "pkg/hmac.go", "status": "read"}], "gaps": []},
        "leads": [{"category": "proprietary", "detail": "private-rule-detail"}],
    }

    # scan_example requires explicit opt-in consent first
    need_consent = _mcp_call(c, tok_a, "submit_scan_example", {"scan_id": str(sid)})
    assert need_consent["error"]["code"] == "consent_required"
    assert c.post("/research/consent", headers=h_a, json={"research_opt_in": True}).status_code == 200

    scan_draft = _mcp_call(c, tok_a, "submit_scan_example", {"scan_id": str(sid), "note": "Check SHA-1 token=" + "ghp_" + "abcdef0123456789"})
    assert scan_draft["status"] == "pending_user_confirmation"
    assert "ghp_abcdef" not in json.dumps(scan_draft["exact_payload_preview"])
    assert "private-rule-detail" not in json.dumps(scan_draft["exact_payload_preview"])
    assert len(rstore.submissions) == 0  # Not stored until web confirmation

    # Detection feedback with optional code_context
    fb_draft = _mcp_call(c, tok_a, "submit_detection_feedback", {
        "label": "false_positive",
        "scan_id": str(sid),
        "finding_id": "f-99",
        "explanation": "Non-crypto checksum use",
        "code_context": "h := sha1.Sum(data)",
    })
    assert fb_draft["requires_code_context_approval"] is True
    assert fb_draft["review_url"].startswith("https://encrypp.test/research/review/")

    # Review HTML resolves cleanly with CSP
    page = c.get(f"/research/review/{fb_draft['draft_id']}", headers={"host": ALLOWED_HOST})
    assert page.status_code == 200
    assert "Content-Security-Policy" in page.headers

    # Cross-account access denied
    assert c.get(f"/research/drafts/{fb_draft['draft_id']}", headers=h_b).status_code == 404
    assert c.post(f"/research/drafts/{fb_draft['draft_id']}/confirm", headers=h_b, json={
        "confirm": True, "payload_sha256": fb_draft["payload_sha256"], "confirm_code_context": True,
    }).status_code == 404
    assert c.delete(f"/research/drafts/{fb_draft['draft_id']}", headers=h_b).status_code == 404

    # Private repository revocation blocks draft inspection and confirmation
    env_clients["gh_svc"].allowed = False
    assert c.get(f"/research/drafts/{fb_draft['draft_id']}", headers=h_a).status_code == 403
    assert c.post(f"/research/drafts/{fb_draft['draft_id']}/confirm", headers=h_a, json={
        "confirm": True, "payload_sha256": fb_draft["payload_sha256"], "confirm_code_context": True,
    }).status_code == 403
    env_clients["gh_svc"].allowed = True

    # Missing code_context checkbox fails closed; mismatch hash fails closed
    assert c.post(f"/research/drafts/{fb_draft['draft_id']}/confirm", headers=h_a, json={
        "confirm": True, "payload_sha256": fb_draft["payload_sha256"], "confirm_code_context": False,
    }).status_code == 422
    assert c.post(f"/research/drafts/{fb_draft['draft_id']}/confirm", headers=h_a, json={
        "confirm": True, "payload_sha256": "0" * 64, "confirm_code_context": True,
    }).status_code == 409

    # Valid confirmation delivers to research-db via research-ingest
    ok = c.post(f"/research/drafts/{fb_draft['draft_id']}/confirm", headers=h_a, json={
        "confirm": True, "payload_sha256": fb_draft["payload_sha256"], "confirm_code_context": True,
    })
    assert ok.status_code == 200 and ok.json()["delivery"] == "delivered"
    assert len(rstore.submissions) == 1
    stored = next(iter(rstore.submissions.values()))
    assert stored["review_status"] == "unverified"
    assert stored["code_context_approved"] is True
    assert stored["research_actor_id"] == pseudonymize_account_id(acct_a, "pseudonym-salt-for-tests")
    assert acct_a not in json.dumps(stored, default=str)

    # Withdrawal removes from research-db
    w = c.post(f"/research/submissions/{fb_draft['draft_id']}/withdraw", headers=h_a)
    assert w.status_code == 200 and w.json()["withdrawn"] is True
    assert len(rstore.submissions) == 0

    # Conversation example explicit flow + retention purge + full account research deletion
    conv = _mcp_call(c, tok_a, "submit_conversation_example", {
        "prompt": "Where is SHA-1 used?", "answer": "SHA-1 appears in pkg/hmac.go",
        "tool_trace": [{"tool": "list_findings", "authorization": "Bearer secret-jwt"}],
    })
    assert conv["exact_payload_preview"]["capture_mode"] == "client_explicit_only"
    assert conv["exact_payload_preview"]["tool_trace"][0]["authorization"] == "[REDACTED]"
    c.post(f"/research/drafts/{conv['draft_id']}/confirm", headers=h_a, json={
        "confirm": True, "payload_sha256": conv["payload_sha256"],
    })
    assert len(rstore.submissions) == 1
    # Retention purge expires past-deadline records
    next(iter(rstore.submissions.values()))["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
    purge_resp = env_clients["ingest_client"].post("/v1/purge", headers={"Authorization": "Bearer ingest-secret-token-value"})
    assert purge_resp.status_code == 200 and purge_resp.json()["purged"] == 1
    assert len(rstore.submissions) == 0
    # Delete draft directly
    assert c.delete(f"/research/drafts/{scan_draft['draft_id']}", headers=h_a).status_code == 200
    # Delete all research data
    assert c.delete("/research/data", headers=h_a).status_code == 200
    assert len(rstore.submissions) == 0


def test_endpoint_alignment_and_browser_constraints(env_clients) -> None:
    c, tok_a = env_clients["client"], env_clients["token_a"]
    # Unauthenticated /api/mcp returns 401 pointing to /api/mcp metadata
    unauth = c.post("/api/mcp", headers={"host": ALLOWED_HOST}, json={})
    assert unauth.status_code == 401
    assert METADATA_URL in unauth.headers.get("www-authenticate", "")

    meta = c.get("/.well-known/oauth-protected-resource/api/mcp", headers={"host": ALLOWED_HOST})
    assert meta.status_code == 200
    assert meta.json()["resource"] == RESOURCE_URL

    # Browser client (non-desktop) in Supabase mode rejects sample and local folder tools
    bad_sample = _mcp_call(c, tok_a, "start_scan", {"target": "sample:python"})
    assert bad_sample["error"]["code"] == "invalid_input"
    bad_local = _mcp_call(c, tok_a, "start_local_scan", {"folder_id": "proj"})
    assert bad_local["error"]["code"] == "desktop_client_required"

    # Legacy /mcp backend path alias remains compatible for authenticated API calls
    assert _mcp_call(c, tok_a, "data_status", {}, path="/mcp")["research_enabled"] is True
