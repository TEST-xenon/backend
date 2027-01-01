"""Consent-based research data builders, redaction, pseudonymization, and bounded outbox."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import threading
from typing import Any
from urllib.parse import urlparse

import httpx
import psycopg

from mcp_api.hosted_wiring import sanitize_untrusted_text
from mcp_api.logging_utils import redact_secrets

RESEARCH_CONSENT_VERSION = "research-2026-12-v1"
FEEDBACK_LABELS = (
    "correct",
    "false_positive",
    "wrong_algorithm",
    "wrong_evidence",
    "missed_crypto",
    "other_detection_issue",
)
EVIDENCE_CLASSES = ("", "mentioned", "called", "implemented", "verified")
ALLOWED_FINDING_SNAPSHOT_FIELDS = (
    "id",
    "rule",
    "severity",
    "confidence",
    "evidence",
    "status",
    "triage",
    "algorithm",
    "mode",
    "key_bits",
    "curve",
    "hash",
    "padding",
    "role",
    "replacement",
)
DEFAULT_MAX_OUTBOX_PENDING = 500
DEFAULT_DRAFT_TTL_MINUTES = 30
DEFAULT_SUBMISSION_RETENTION_DAYS = 180

_EXTRA_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1[REDACTED_CREDS]@"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|api_key|access_token|refresh_token|private_key)\b(\s*[:=]\s*)([^\s,;'\"]{4,})"), r"\1\2[REDACTED]"),
)
_BLOCKED_TRACE_KEYS = frozenset({
    "authorization",
    "cookie",
    "set-cookie",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "secret",
    "password",
    "private_key",
    "webhook_secret",
    "client_secret",
    "x-hub-signature-256",
    "stripe-signature",
})


class ResearchMetrics:
    """Thread-safe delivery metrics surfaced cleanly on /metrics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.attempts_total = 0
        self.failures_total = 0
        self.dropped_total = 0

    def record_attempt(self) -> None:
        with self._lock:
            self.attempts_total += 1

    def record_failure(self) -> None:
        with self._lock:
            self.failures_total += 1

    def record_dropped(self) -> None:
        with self._lock:
            self.dropped_total += 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "attempts_total": self.attempts_total,
                "failures_total": self.failures_total,
                "dropped_total": self.dropped_total,
            }


def is_research_enabled(env: Mapping[str, str]) -> bool:
    """Fail-closed gate for consent-based research collection."""
    return env.get("RESEARCH_ENABLED", "false").strip().lower() == "true"


def read_secret_file(path_value: str) -> str:
    path_str = path_value.strip()
    if not path_str:
        return ""
    path = Path(path_str)
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8").strip()


def derive_resource_origin(env: Mapping[str, str], allowed_host: str) -> str:
    resource_url = env.get("MCP_RESOURCE_URL", "").strip()
    if resource_url:
        parsed = urlparse(resource_url)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
    return f"http://{allowed_host}"


def pseudonymize_account_id(account_id: str, salt: str) -> str:
    key = salt.encode("utf-8") if salt else b"encrypp-local-dev-research-salt"
    digest = hmac.new(key, f"encrypp-research-v1:{account_id}".encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:40]


def redact_research_text(value: str, *, limit: int = 1000, preserve_newlines: bool = False) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = redact_secrets(value)
    for pattern, replacement in _EXTRA_SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if preserve_newlines:
        out = "".join(ch for ch in cleaned if ch in "\n\t" or (ch.isprintable() and ch not in "\u202e\u202d\u202c\u202b\u202a"))
        return out[:limit]
    return sanitize_untrusted_text(cleaned, limit=limit)


def scrub_research_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_research_text(value, limit=1000)
    if isinstance(value, list):
        return [scrub_research_value(item, depth=depth + 1) for item in value[:20]]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in list(value.items())[:25]:
            key_str = sanitize_untrusted_text(str(k), limit=64)
            if key_str.lower() in _BLOCKED_TRACE_KEYS:
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = scrub_research_value(v, depth=depth + 1)
        return cleaned
    return redact_research_text(str(value), limit=200)


def canonical_payload_hash(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_lookup_event(
    *,
    research_actor_id: str,
    raw_term: str,
    matched: bool,
    matched_algorithm_id: str | None,
    auth_method: str,
    client_id: str | None = None,
    result_type: str | None = None,
) -> dict[str, Any]:
    sanitized = redact_research_text(raw_term, limit=64).strip()[:64] or "[REDACTED]"
    normalized = " ".join(sanitized.lower().split())[:64] or "[redacted]"
    meta: dict[str, Any] = {"source": "mcp", "auth_method": sanitize_untrusted_text(auth_method, limit=32)}
    if client_id:
        meta["client_id"] = redact_research_text(client_id, limit=64)
    if result_type:
        meta["result_type"] = sanitize_untrusted_text(result_type, limit=32)
    return {
        "research_actor_id": research_actor_id,
        "sanitized_term": sanitized,
        "normalized_term": normalized,
        "matched": bool(matched),
        "matched_algorithm_id": sanitize_untrusted_text(matched_algorithm_id, limit=128) if matched and matched_algorithm_id else None,
        "metadata": meta,
        "consent_version": RESEARCH_CONSENT_VERSION,
        "consented_at": datetime.now(timezone.utc).isoformat(),
        "provenance": "mcp_lookup",
    }


def classify_scan_kind(scan_row: Mapping[str, Any] | None) -> str:
    """Distinguish local folder scans ('desktop') from repository-derived device scans ('device_github')."""
    if scan_row is None:
        return "unknown"
    kind = str(scan_row.get("kind", ""))
    if kind == "desktop" and scan_row.get("github_repo"):
        return "device_github"
    return kind if kind in ("sample", "github", "desktop") else "unknown"


def build_finding_filter_event(
    *,
    research_actor_id: str,
    scan_kind: str,
    triage: str,
    min_severity: str,
    algorithm: str,
    total_matches: int,
    returned_count: int,
) -> dict[str, Any]:
    normalized_algo = " ".join(redact_research_text(algorithm, limit=64).lower().split())[:64] if algorithm else ""
    kind = scan_kind if scan_kind in ("sample", "github", "desktop", "device_github") else "unknown"
    return {
        "research_actor_id": research_actor_id,
        "day": datetime.now(timezone.utc).date().isoformat(),
        "scan_kind": kind,
        "triage": triage,
        "min_severity": min_severity,
        "has_algorithm_filter": bool(normalized_algo),
        "algorithm_filter": normalized_algo,
        "total_matches": max(0, int(total_matches)),
        "returned_count": max(0, int(returned_count)),
    }


def allowlist_finding_snapshot(finding: Mapping[str, Any]) -> dict[str, Any]:
    """Extract only safe non-source metadata fields from a scanner finding."""
    snap: dict[str, Any] = {}
    for key in ALLOWED_FINDING_SNAPSHOT_FIELDS:
        if key not in finding:
            continue
        val = finding[key]
        if isinstance(val, str):
            snap[key] = redact_research_text(val, limit=200)
        elif isinstance(val, (int, float, bool)) or val is None:
            snap[key] = val
    return snap


def _sanitize_relative_path(path_value: str) -> str | None:
    norm = path_value.replace("\\", "/").strip()
    if not norm or norm.startswith("/") or ":" in norm or ".." in norm.split("/"):
        return None
    return redact_research_text(norm, limit=240)


def build_scan_example_payload(
    *,
    scan_row: Mapping[str, Any],
    result_row: Mapping[str, Any],
    note: str = "",
    include_findings: bool = True,
    include_coverage: bool = True,
    include_relative_paths: bool = False,
) -> tuple[dict[str, Any], bool]:
    summary_raw = result_row.get("summary") if isinstance(result_row.get("summary"), Mapping) else {}
    safe_summary: dict[str, Any] = {}
    for key in ("files_seen", "files_read", "files_partial", "files_skipped", "review", "background", "by_severity", "by_algorithm", "truncated", "scanner_version", "data_version"):
        if key in summary_raw:
            safe_summary[key] = scrub_research_value(summary_raw[key])

    classified_kind = classify_scan_kind(scan_row)
    payload: dict[str, Any] = {
        "submission_type": "scan_example",
        "scan_kind": classified_kind,
        "summary": safe_summary,
        "contains_source_code": False,
        "contains_proprietary_rules": False,
    }
    clean_note = redact_research_text(note, limit=500).strip()
    if clean_note:
        payload["note"] = clean_note

    contains_repo_detail = bool(classified_kind in ("github", "device_github"))

    if include_coverage:
        cov = result_row.get("coverage") if isinstance(result_row.get("coverage"), Mapping) else {}
        if scan_row.get("kind") == "desktop":
            payload["coverage_summary"] = scrub_research_value(cov)
        else:
            files = cov.get("files") if isinstance(cov.get("files"), list) else []
            gaps = cov.get("gaps") if isinstance(cov.get("gaps"), list) else []
            status_counts: dict[str, int] = {}
            for item in files:
                st = str(item.get("status", "")) if isinstance(item, Mapping) else ""
                status_counts[st] = status_counts.get(st, 0) + 1
            reason_counts: dict[str, int] = {}
            for gap in gaps:
                rs = str(gap.get("reason", "")) if isinstance(gap, Mapping) else ""
                reason_counts[rs] = reason_counts.get(rs, 0) + 1
            payload["coverage_summary"] = {
                "counts_by_status": status_counts,
                "counts_by_reason": reason_counts,
            }

    if include_findings:
        findings_raw = result_row.get("findings") if isinstance(result_row.get("findings"), list) else []
        sample_findings = []
        for item in findings_raw[:25]:
            if not isinstance(item, Mapping):
                continue
            snap = allowlist_finding_snapshot(item)
            if include_relative_paths and isinstance(item.get("file"), str):
                rel = _sanitize_relative_path(item["file"])
                if rel:
                    snap["file"] = rel
                    contains_repo_detail = True
            sample_findings.append(snap)
        payload["findings_sample"] = sample_findings

    return payload, contains_repo_detail


def build_detection_feedback_payload(
    *,
    label: str,
    scan_row: Mapping[str, Any] | None,
    result_row: Mapping[str, Any] | None,
    finding_id: str = "",
    explanation: str = "",
    expected_algorithm: str = "",
    expected_evidence: str = "",
    code_context: str = "",
) -> tuple[dict[str, Any], bool, bool]:
    if label not in FEEDBACK_LABELS:
        raise ValueError("Invalid detection feedback label.")
    if expected_evidence not in EVIDENCE_CLASSES:
        raise ValueError("Invalid expected_evidence class.")
    if len(expected_algorithm) > 64:
        raise ValueError("expected_algorithm must be at most 64 characters.")
    if len(code_context.encode("utf-8")) > 4096:
        raise ValueError("code_context must be at most 4096 bytes.")

    payload: dict[str, Any] = {
        "submission_type": "detection_feedback",
        "label": label,
        "triage_status": "unverified",
        "auto_rule_mutation": False,
    }
    clean_explanation = redact_research_text(explanation, limit=1000).strip()
    if clean_explanation:
        payload["explanation"] = clean_explanation
    clean_expected_algo = redact_research_text(expected_algorithm, limit=64).strip()
    if clean_expected_algo:
        payload["expected_algorithm"] = clean_expected_algo
    if expected_evidence:
        payload["expected_evidence"] = expected_evidence

    contains_repo_detail = False
    if scan_row is not None:
        classified_kind = classify_scan_kind(scan_row)
        payload["scan_kind"] = classified_kind
        if classified_kind in ("github", "device_github"):
            contains_repo_detail = True
        if result_row is not None:
            findings = result_row.get("findings") if isinstance(result_row.get("findings"), list) else []
            matched_finding = None
            if finding_id:
                for item in findings:
                    if isinstance(item, Mapping) and str(item.get("id", "")) == finding_id:
                        matched_finding = allowlist_finding_snapshot(item)
                        contains_repo_detail = True
                        break
            if matched_finding is not None:
                payload["finding_snapshot"] = matched_finding
            elif findings and not finding_id:
                payload["scan_summary"] = scrub_research_value(result_row.get("summary") or {})

    clean_code = redact_research_text(code_context, limit=4096, preserve_newlines=True).strip()
    contains_code_context = bool(clean_code)
    if contains_code_context:
        payload["code_context"] = clean_code

    return payload, contains_code_context, contains_repo_detail


def build_conversation_example_payload(
    *,
    prompt: str = "",
    answer: str = "",
    tool_trace: list[dict[str, Any]] | None = None,
    scan_id: str = "",
    note: str = "",
    scan_kind: str = "",
) -> tuple[dict[str, Any], bool]:
    if len(prompt.encode("utf-8")) > 8192:
        raise ValueError("prompt must be at most 8192 bytes.")
    if len(answer.encode("utf-8")) > 16384:
        raise ValueError("answer must be at most 16384 bytes.")
    clean_prompt = redact_research_text(prompt, limit=8192, preserve_newlines=True).strip()
    clean_answer = redact_research_text(answer, limit=16384, preserve_newlines=True).strip()
    clean_trace: list[Any] = []
    if tool_trace is not None:
        if not isinstance(tool_trace, list) or len(tool_trace) > 20:
            raise ValueError("tool_trace must be a list of at most 20 steps.")
        clean_trace = [scrub_research_value(step) for step in tool_trace]
        if len(json.dumps(clean_trace, ensure_ascii=True).encode("utf-8")) > 16384:
            raise ValueError("tool_trace serialized size exceeds 16384 bytes.")
    if not clean_prompt and not clean_answer and not clean_trace:
        raise ValueError("Provide an explicit prompt, answer, or tool_trace.")

    payload: dict[str, Any] = {
        "submission_type": "conversation_example",
        "capture_mode": "client_explicit_only",
        "prompt": clean_prompt,
        "answer": clean_answer,
        "tool_trace": clean_trace,
    }
    if scan_id:
        payload["scan_id"] = scan_id
    if scan_kind:
        payload["scan_kind"] = scan_kind
    clean_note = redact_research_text(note, limit=500).strip()
    if clean_note:
        payload["note"] = clean_note
    return payload, bool(scan_kind in ("github", "device_github"))


def enqueue_outbox_event(
    conn,
    *,
    event_kind: str,
    payload: dict[str, Any],
    account_id: str | None = None,
    idempotency_key: str | None = None,
    max_pending: int = DEFAULT_MAX_OUTBOX_PENDING,
    metrics: ResearchMetrics | None = None,
) -> str | None:
    """Enqueue a bounded asynchronous research delivery event without failing caller workflows."""
    pending = conn.execute("SELECT count(*) AS n FROM mcp.research_outbox WHERE status='pending'").fetchone()["n"]
    if pending >= max_pending and event_kind in ("lookup_event", "finding_filter_aggregate"):
        if metrics is not None:
            metrics.record_dropped()
        return None
    idem = idempotency_key or f"{event_kind}-{secrets.token_hex(16)}"
    row = conn.execute(
        """INSERT INTO mcp.research_outbox (idempotency_key, account_id, event_kind, payload)
           VALUES (%s, %s, %s, %s)
           ON CONFLICT (idempotency_key) DO NOTHING
           RETURNING id""",
        (idem, account_id, event_kind, json.dumps(payload)),
    ).fetchone()
    return str(row["id"]) if row else idem


def deliver_single_outbox_item(
    conn,
    *,
    row: Mapping[str, Any],
    http_client: Any,
    ingest_url: str,
    ingest_token: str,
    metrics: ResearchMetrics | None = None,
) -> bool:
    """Deliver one outbox row to research-ingest, recording retries and backoff cleanly."""
    if not ingest_url or not ingest_token:
        return False
    if metrics is not None:
        metrics.record_attempt()
    item_id = row["id"]
    idem = row["idempotency_key"]
    kind = row["event_kind"]
    payload = row["payload"] if isinstance(row["payload"], dict) else json.loads(row["payload"])
    try:
        response = http_client.post(
            ingest_url.rstrip("/") + "/v1/ingest",
            headers={"Authorization": f"Bearer {ingest_token}"},
            json={"idempotency_key": idem, "event_kind": kind, "payload": payload},
            timeout=3.0,
        )
        if response.status_code == 200:
            conn.execute(
                """UPDATE mcp.research_outbox
                      SET status='delivered', delivered_at=now(), last_error=NULL
                    WHERE id=%s""",
                (item_id,),
            )
            return True
        error_msg = f"http_{response.status_code}"
    except (httpx.HTTPError, OSError, ValueError) as exc:
        error_msg = sanitize_untrusted_text(type(exc).__name__, limit=80)

    if metrics is not None:
        metrics.record_failure()
    attempts = int(row.get("attempts", 0)) + 1
    max_attempts = int(row.get("max_attempts", 6))
    if attempts >= max_attempts:
        conn.execute(
            """UPDATE mcp.research_outbox
                  SET status='failed', attempts=%s, last_error=%s
                WHERE id=%s""",
            (attempts, error_msg, item_id),
        )
    else:
        backoff = min(600, 5 * (2 ** max(0, attempts - 1)))
        conn.execute(
            """UPDATE mcp.research_outbox
                  SET status='pending', attempts=%s, last_error=%s,
                      next_attempt_at=now() + make_interval(secs => %s)
                WHERE id=%s""",
            (attempts, error_msg, backoff, item_id),
        )
    return False


def flush_outbox_batch(
    db_factory: Any,
    *,
    http_client: Any,
    ingest_url: str,
    ingest_token: str,
    limit: int = 20,
    metrics: ResearchMetrics | None = None,
) -> dict[str, int]:
    """Flush up to `limit` due outbox events without crashing callers on outage."""
    delivered = 0
    failed = 0
    if not ingest_url or not ingest_token:
        return {"delivered": 0, "failed": 0}
    try:
        with db_factory() as conn:
            rows = conn.execute(
                """SELECT id, idempotency_key, event_kind, payload, attempts, max_attempts
                     FROM mcp.research_outbox
                    WHERE status='pending' AND next_attempt_at <= now()
                    ORDER BY created_at LIMIT %s""",
                (limit,),
            ).fetchall()
            for row in rows:
                ok = deliver_single_outbox_item(
                    conn,
                    row=row,
                    http_client=http_client,
                    ingest_url=ingest_url,
                    ingest_token=ingest_token,
                    metrics=metrics,
                )
                if ok:
                    delivered += 1
                else:
                    failed += 1
    except (OSError, psycopg.Error):
        pass
    return {"delivered": delivered, "failed": failed}
