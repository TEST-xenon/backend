"""Isolated private research ingestion service backed exclusively by research-db."""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Literal
from uuid import UUID
import asyncio
import hmac
import json
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

RESEARCH_DB_HOST = os.environ.get("RESEARCH_DB_HOST", "research-db")
RESEARCH_DB_NAME = os.environ.get("RESEARCH_DB_NAME", "research")
RESEARCH_DB_USER = os.environ.get("RESEARCH_DB_USER", "research_ingest")
DEFAULT_PURGE_SECONDS = 3600


def _default_db():
    pw_file = os.environ.get("RESEARCH_DB_PASSWORD_FILE", "/run/secrets/research_db_ingest_password")
    password = Path(pw_file).read_text(encoding="ascii").strip()
    return psycopg.connect(
        host=RESEARCH_DB_HOST,
        dbname=RESEARCH_DB_NAME,
        user=RESEARCH_DB_USER,
        password=password,
        row_factory=dict_row,
        connect_timeout=5,
    )


def _load_ingest_token() -> str:
    token_file = os.environ.get("RESEARCH_INGEST_TOKEN_FILE", "/run/secrets/research_ingest_token").strip()
    if token_file and Path(token_file).is_file():
        return Path(token_file).read_text(encoding="utf-8").strip()
    return ""


class _IngestState:
    def __init__(self) -> None:
        self.db_factory: Callable[[], Any] = _default_db
        self.ingest_token: str | None = None

    def get_token(self) -> str:
        if self.ingest_token is not None:
            return self.ingest_token
        return _load_ingest_token()


_state = _IngestState()


def configure_runtime(*, db_factory: Callable[[], Any] | None = None, ingest_token: str | None = None) -> None:
    """Configure DB factory and internal bearer token for tests or startup."""
    if db_factory is not None:
        _state.db_factory = db_factory
    if ingest_token is not None:
        _state.ingest_token = ingest_token


class IngestRequest(BaseModel):
    idempotency_key: str = Field(min_length=8, max_length=128)
    event_kind: Literal[
        "lookup_event",
        "finding_filter_aggregate",
        "confirmed_submission",
        "withdraw_submission",
        "delete_actor_data",
    ]
    payload: dict[str, Any]


def _check_auth(request: Request) -> JSONResponse | None:
    expected = _state.get_token()
    if not expected:
        return JSONResponse({"error": "ingest_not_configured"}, status_code=503, headers={"Cache-Control": "no-store"})
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:], expected):
        return JSONResponse({"error": "not_authorized"}, status_code=401, headers={"Cache-Control": "no-store"})
    return None


def _ingest_lookup(conn, idem_key: str, p: dict[str, Any]) -> dict[str, Any]:
    sanitized = str(p.get("sanitized_term", "")).strip()[:64]
    normalized = str(p.get("normalized_term", "")).strip()[:64]
    actor_id = str(p.get("research_actor_id", ""))
    if not sanitized or not normalized or not 16 <= len(actor_id) <= 128:
        raise ValueError("invalid lookup payload")
    matched = bool(p.get("matched", False))
    matched_id = p.get("matched_algorithm_id")
    matched_id_str = str(matched_id)[:128] if matched_id else None
    metadata = p.get("metadata") if isinstance(p.get("metadata"), dict) else {}
    consent_version = str(p.get("consent_version", "research-2026-12-v1"))[:64]
    consented_at = str(p.get("consented_at") or datetime.now(timezone.utc).isoformat())
    provenance = str(p.get("provenance", "mcp_tool"))[:64]
    row = conn.execute(
        """INSERT INTO research.lookup_events
           (idempotency_key, research_actor_id, sanitized_term, normalized_term,
            matched, matched_algorithm_id, metadata, consent_version, consented_at, provenance)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (idempotency_key) DO NOTHING
           RETURNING id""",
        (idem_key, actor_id, sanitized, normalized, matched, matched_id_str,
         json.dumps(metadata), consent_version, consented_at, provenance),
    ).fetchone()
    return {"accepted": True, "deduplicated": row is None}


def _ingest_filter_aggregate(conn, idem_key: str, p: dict[str, Any]) -> dict[str, Any]:
    actor_id = str(p.get("research_actor_id", ""))
    if not 16 <= len(actor_id) <= 128:
        raise ValueError("invalid actor_id")
    day = str(p.get("day") or datetime.now(timezone.utc).date().isoformat())
    receipt = conn.execute(
        """INSERT INTO research.finding_filter_receipts (idempotency_key, research_actor_id, day)
           VALUES (%s,%s,%s)
           ON CONFLICT (idempotency_key) DO NOTHING
           RETURNING idempotency_key""",
        (idem_key, actor_id, day),
    ).fetchone()
    if receipt is None:
        return {"accepted": True, "deduplicated": True}

    scan_kind = str(p.get("scan_kind", "unknown"))
    if scan_kind not in ("sample", "github", "desktop", "unknown"):
        scan_kind = "unknown"
    triage = str(p.get("triage", "review"))
    min_severity = str(p.get("min_severity", "info"))
    has_algo = bool(p.get("has_algorithm_filter", False))
    algo_filter = str(p.get("algorithm_filter", ""))[:64]
    total_matches = max(0, int(p.get("total_matches", 0)))
    returned_count = max(0, int(p.get("returned_count", 0)))
    conn.execute(
        """INSERT INTO research.finding_filter_usage
           (day, scan_kind, triage, min_severity, has_algorithm_filter, algorithm_filter,
            call_count, total_matches_sum, returned_count_sum, last_seen_at, expires_at)
           VALUES (%s,%s,%s,%s,%s,%s,1,%s,%s,now(),now() + interval '90 days')
           ON CONFLICT (day, scan_kind, triage, min_severity, has_algorithm_filter, algorithm_filter)
           DO UPDATE SET
               call_count = research.finding_filter_usage.call_count + 1,
               total_matches_sum = research.finding_filter_usage.total_matches_sum + EXCLUDED.total_matches_sum,
               returned_count_sum = research.finding_filter_usage.returned_count_sum + EXCLUDED.returned_count_sum,
               last_seen_at = now(),
               expires_at = GREATEST(research.finding_filter_usage.expires_at, EXCLUDED.expires_at)""",
        (day, scan_kind, triage, min_severity, has_algo, algo_filter, total_matches, returned_count),
    )
    return {"accepted": True, "deduplicated": False}


def _ingest_confirmed_submission(conn, idem_key: str, p: dict[str, Any]) -> dict[str, Any]:
    if p.get("user_confirmed") is not True:
        raise ValueError("explicit user web confirmation is required")
    submission_id = UUID(str(p["submission_id"]))
    actor_id = str(p["research_actor_id"])
    sub_type = str(p["submission_type"])
    consent_version = str(p["consent_version"])[:64]
    consented_at = str(p["consented_at"])
    provenance = str(p["provenance"])[:64]
    scan_id = UUID(str(p["scan_id"])) if p.get("scan_id") else None
    finding_id = str(p["finding_id"])[:128] if p.get("finding_id") else None
    code_approved = bool(p.get("code_context_approved", False))
    payload_sha256 = str(p["payload_sha256"])
    body = p.get("payload")
    if not isinstance(body, dict) or len(payload_sha256) != 64:
        raise ValueError("invalid confirmed submission payload")
    expires_days = max(1, min(365, int(p.get("retention_days", 180))))
    expires_at = (datetime.now(timezone.utc) + timedelta(days=expires_days)).isoformat()
    conn.execute(
        """INSERT INTO research.consents (research_actor_id, consent_version, opted_in, at)
           VALUES (%s,%s,true,%s)""",
        (actor_id, consent_version, consented_at),
    )
    row = conn.execute(
        """INSERT INTO research.submissions
           (submission_id, idempotency_key, research_actor_id, submission_type,
            consent_version, consented_at, provenance, scan_id, finding_id,
            review_status, code_context_approved, payload_sha256, payload, expires_at)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,'unverified',%s,%s,%s,%s)
           ON CONFLICT (idempotency_key) DO NOTHING
           RETURNING submission_id""",
        (
            submission_id,
            idem_key,
            actor_id,
            sub_type,
            consent_version,
            consented_at,
            provenance,
            scan_id,
            finding_id,
            code_approved,
            payload_sha256,
            json.dumps(body),
            expires_at,
        ),
    ).fetchone()
    return {"accepted": True, "deduplicated": row is None, "submission_id": str(submission_id)}


def _ingest_withdraw_submission(conn, p: dict[str, Any]) -> dict[str, Any]:
    actor_id = str(p["research_actor_id"])
    submission_id = UUID(str(p["submission_id"]))
    row = conn.execute(
        "DELETE FROM research.submissions WHERE submission_id=%s AND research_actor_id=%s RETURNING submission_id",
        (submission_id, actor_id),
    ).fetchone()
    return {"accepted": True, "deleted": row is not None}


def _ingest_delete_actor(conn, p: dict[str, Any]) -> dict[str, Any]:
    actor_id = str(p["research_actor_id"])
    if not 16 <= len(actor_id) <= 128:
        raise ValueError("invalid actor_id")
    row = conn.execute("SELECT research.delete_actor_data(%s) AS n", (actor_id,)).fetchone()
    return {"accepted": True, "deleted_rows": int(row["n"]) if row else 0}


async def _purge_loop(stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        try:
            with _state.db_factory() as conn:
                conn.execute("SELECT research.purge_expired()")
        except (OSError, psycopg.Error):
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=DEFAULT_PURGE_SECONDS)
            return
        except asyncio.TimeoutError:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    stop_event = asyncio.Event()
    task = asyncio.create_task(_purge_loop(stop_event))
    yield
    stop_event.set()
    try:
        await asyncio.wait_for(task, timeout=5.0)
    except asyncio.TimeoutError:
        task.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None)


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
def readyz():
    try:
        with _state.db_factory() as conn:
            conn.execute("SELECT 1")
        return {"ready": True}
    except (OSError, psycopg.Error):
        return JSONResponse({"ready": False}, status_code=503)


@app.post("/v1/ingest")
def ingest(req: IngestRequest, request: Request):
    denied = _check_auth(request)
    if denied is not None:
        return denied
    try:
        with _state.db_factory() as conn:
            if req.event_kind == "lookup_event":
                return _ingest_lookup(conn, req.idempotency_key, req.payload)
            if req.event_kind == "finding_filter_aggregate":
                return _ingest_filter_aggregate(conn, req.idempotency_key, req.payload)
            if req.event_kind == "confirmed_submission":
                return _ingest_confirmed_submission(conn, req.idempotency_key, req.payload)
            if req.event_kind == "withdraw_submission":
                return _ingest_withdraw_submission(conn, req.payload)
            if req.event_kind == "delete_actor_data":
                return _ingest_delete_actor(conn, req.payload)
            return JSONResponse({"error": "invalid_input"}, status_code=422)
    except (KeyError, TypeError, ValueError):
        return JSONResponse({"error": "invalid_input"}, status_code=422)


@app.get("/v1/submissions")
def list_submissions(actor_id: str, request: Request):
    denied = _check_auth(request)
    if denied is not None:
        return denied
    if not 16 <= len(actor_id) <= 128:
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    with _state.db_factory() as conn:
        rows = conn.execute(
            """SELECT submission_id, submission_type, consent_version, consented_at,
                      provenance, scan_id, finding_id, review_status,
                      code_context_approved, payload_sha256, created_at, expires_at
                 FROM research.submissions
                WHERE research_actor_id=%s
                ORDER BY created_at DESC LIMIT 100""",
            (actor_id,),
        ).fetchall()
    return {
        "submissions": [
            {
                "submission_id": str(r["submission_id"]),
                "submission_type": r["submission_type"],
                "consent_version": r["consent_version"],
                "consented_at": r["consented_at"].isoformat() if hasattr(r["consented_at"], "isoformat") else str(r["consented_at"]),
                "provenance": r["provenance"],
                "scan_id": str(r["scan_id"]) if r["scan_id"] else None,
                "finding_id": r["finding_id"],
                "review_status": r["review_status"],
                "code_context_approved": bool(r["code_context_approved"]),
                "payload_sha256": r["payload_sha256"],
                "created_at": r["created_at"].isoformat() if hasattr(r["created_at"], "isoformat") else str(r["created_at"]),
                "expires_at": r["expires_at"].isoformat() if hasattr(r["expires_at"], "isoformat") else str(r["expires_at"]),
            }
            for r in rows
        ]
    }


@app.post("/v1/purge")
def purge(request: Request):
    denied = _check_auth(request)
    if denied is not None:
        return denied
    with _state.db_factory() as conn:
        row = conn.execute("SELECT research.purge_expired() AS n").fetchone()
    return {"purged": int(row["n"]) if row else 0}
