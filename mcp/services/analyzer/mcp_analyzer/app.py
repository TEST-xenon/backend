from collections import Counter, OrderedDict
from pathlib import Path
import threading
from uuid import UUID
import json
import os
import re
import subprocess
import tempfile

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from mcp_analyzer.gap_finder import RuleSchemaError, load_ruleset_from_env, run_gap_finder
from mcp_analyzer.isolation import (
    IsolationError,
    build_isolated_env,
    build_scan_argv,
    enforce_evidence_integrity,
    resolve_job_source,
    run_isolated_process,
    sanitize_untrusted_text,
)

app = FastAPI(docs_url=None, redoc_url=None)
WORK = Path(os.environ.get("WORK_ROOT", "/work"))
SCANNER = os.environ.get("SCANNER", "/app/scanner")
LOOKUP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/+:-]{0,63}$")
_SUBPROCESS_SEM = threading.BoundedSemaphore(max(2, min(16, int(os.environ.get("ANALYZER_MAX_CONCURRENT_SUBPROCESSES", "6")))))
_STATUS_LOCK = threading.Lock()
_STATUS_CACHE: dict[str, dict] = {}
_LOOKUP_LOCK = threading.Lock()
_LOOKUP_CACHE: OrderedDict[tuple[str, str], dict] = OrderedDict()
_MAX_LOOKUP_CACHE = 512
SNIPPET_EXTENSIONS = {
    "python": ".py",
    "go": ".go",
    "javascript": ".js",
    "typescript": ".ts",
    "java": ".java",
    "c": ".c",
    "cpp": ".cpp",
    "rust": ".rs",
    "csharp": ".cs",
    "php": ".php",
    "ruby": ".rb",
    "yaml": ".yml",
    "json": ".json",
    "pem": ".pem",
    "": ".txt",
}


class ScanRequest(BaseModel):
    job_id: UUID
    timeout_seconds: int = Field(default=600, ge=10, le=900)
    run_gap_finder: bool = False


class SnippetRequest(BaseModel):
    code: str = Field(min_length=1, max_length=16384)
    language: str = Field(default="", max_length=24)


class LookupRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)


def run_scanner(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    try:
        with _SUBPROCESS_SEM:
            return subprocess.run(
                [SCANNER, "--offline", *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "GOMAXPROCS": "2"},
            )
    except subprocess.TimeoutExpired:
        raise HTTPException(504, "scan_timed_out") from None
    except OSError:
        raise HTTPException(500, "scan_failed") from None


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/lookup")
def lookup(req: LookupRequest) -> dict:
    if not LOOKUP.fullmatch(req.name):
        raise HTTPException(422, "invalid_input")
    cache_key = (SCANNER, req.name)
    with _LOOKUP_LOCK:
        cached = _LOOKUP_CACHE.get(cache_key)
        if cached is not None:
            _LOOKUP_CACHE.move_to_end(cache_key)
            return dict(cached)
    result = run_scanner(["knowledge", "show", req.name, "--json"], 10)
    if result.returncode not in (0, 1):
        raise HTTPException(500, "internal")
    try:
        value = json.loads(result.stdout)
    except ValueError:
        raise HTTPException(500, "internal") from None
    if result.returncode == 1:
        payload: dict = {"found": False}
    else:
        entity = value["entity"]
        payload = {
            "found": True,
            "id": entity["id"],
            "type": entity["type"],
            "quantum": value.get("effective_quantum"),
            "status": entity.get("status", []),
            "parts": entity.get("parts", []),
            "replacements": value.get("replacements", []),
            "policy": value.get("rules", []),
            "sources": entity.get("sources", []),
        }
    with _LOOKUP_LOCK:
        _LOOKUP_CACHE[cache_key] = payload
        _LOOKUP_CACHE.move_to_end(cache_key)
        while len(_LOOKUP_CACHE) > _MAX_LOOKUP_CACHE:
            _LOOKUP_CACHE.popitem(last=False)
    return dict(payload)


@app.get("/data-status")
def data_status() -> dict:
    with _STATUS_LOCK:
        cached = _STATUS_CACHE.get(SCANNER)
        if cached is not None:
            return dict(cached)
        status = run_scanner(["data", "status", "--json"], 10)
        version = run_scanner(["--version"], 10)
        if status.returncode or version.returncode:
            raise HTTPException(500, "internal")
        try:
            data = json.loads(status.stdout)
        except ValueError:
            raise HTTPException(500, "internal") from None
        payload = {
            "scanner_version": version.stdout.strip(),
            "data_version": data.get("version"),
            "service_version": "0.1.0",
        }
        _STATUS_CACHE[SCANNER] = payload
        return dict(payload)


def clean(value: str, limit: int = 1000) -> str:
    """Keep scanned text as short, printable data."""
    return sanitize_untrusted_text(value, limit=limit)


@app.post("/scan")
def scan(req: ScanRequest) -> dict:
    try:
        source = resolve_job_source(WORK, req.job_id)
    except IsolationError as exc:
        status = 404 if exc.code == "not_found" else 400
        raise HTTPException(status, exc.code) from None
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        output = tmp_path / "result.json"
        argv = build_scan_argv(
            scanner_path=SCANNER,
            source_dir=source,
            output_file=output,
            workers=2,
        )
        try:
            result = run_isolated_process(
                argv,
                env=build_isolated_env(tmp_path),
                timeout_seconds=req.timeout_seconds,
                cwd=tmp_path,
            )
        except IsolationError as exc:
            status = 504 if exc.code == "scan_timed_out" else 500
            raise HTTPException(status, exc.code) from None
        if result.returncode not in (0, 1) or not output.is_file():
            raise HTTPException(500, "scan_failed")
        if output.stat().st_size > 5_000_000:
            raise HTTPException(413, "report_too_large")
        try:
            report = json.loads(output.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise HTTPException(500, "scan_failed") from None
    findings = report.get("findings", [])
    gaps = report.get("coverage_gaps", [])
    coverage = report.get("coverage_files", [])
    if len(findings) > 5000:
        findings = findings[:5000]
    try:
        enforce_evidence_integrity(findings)
    except IsolationError as exc:
        raise HTTPException(500, exc.code) from None
    for finding in findings:
        for field in ("file", "function", "detail"):
            if isinstance(finding.get(field), str):
                finding[field] = clean(finding[field])
    for item in coverage + gaps:
        if isinstance(item.get("file"), str):
            item["file"] = clean(item["file"])
    status_by_file = {item.get("file"): item.get("status") for item in coverage}
    for gap in gaps:
        gap["status"] = status_by_file.get(gap.get("file"), "partial")
    leads = report.get("leads", [])[:5000]
    if req.run_gap_finder:
        existing_locs = {
            (str(f.get("file", "")), int(f["line"]))
            for f in findings
            if isinstance(f.get("line"), int)
        }
        try:
            gf = run_gap_finder(
                source,
                ruleset=load_ruleset_from_env(),
                existing_finding_locations=existing_locs,
            )
            leads = gf["leads"]
        except RuleSchemaError:
            raise HTTPException(500, "gap_finder_rules_invalid") from None
    by_status = Counter(item.get("status", "") for item in coverage)
    by_severity = Counter(item.get("severity", "") for item in findings)
    by_algorithm = Counter(item.get("algorithm", "") for f in findings if f.get("algorithm") for item in (f,))
    summary = {"files_seen": len(coverage), "files_read": by_status["read"],
               "files_partial": by_status["partial"], "files_skipped": by_status["skipped"],
               "review": sum(f.get("triage") == "review" for f in findings),
               "background": sum(f.get("triage") == "background" for f in findings),
               "by_severity": dict(by_severity), "by_algorithm": dict(by_algorithm.most_common(20)),
               "unreported_leads": len(leads),
               "truncated": len(report.get("findings", [])) > len(findings)}
    versions = data_status()
    summary["scanner_version"] = versions["scanner_version"]
    summary["data_version"] = versions["data_version"]
    return {"summary": summary, "findings": findings, "coverage": coverage, "gaps": gaps,
            "leads": leads}


@app.post("/gap-finder")
def gap_finder_endpoint(req: ScanRequest) -> dict:
    """Run the deterministic server-only gap finder on an existing job checkout."""
    try:
        source = resolve_job_source(WORK, req.job_id)
    except IsolationError as exc:
        status = 404 if exc.code == "not_found" else 400
        raise HTTPException(status, exc.code) from None
    try:
        return run_gap_finder(source, ruleset=load_ruleset_from_env())
    except RuleSchemaError:
        raise HTTPException(500, "gap_finder_rules_invalid") from None


@app.post("/check-snippet")
def check_snippet(req: SnippetRequest) -> dict:
    """Ephemerally scan a <=16 KiB user-submitted snippet with no persistence."""
    lang = req.language.strip().lower()
    if lang not in SNIPPET_EXTENSIONS:
        raise HTTPException(422, "unsupported_language")
    ext = SNIPPET_EXTENSIONS[lang]
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        src_dir = tmp_path / "src"
        src_dir.mkdir(mode=0o700)
        snippet_file = src_dir / f"snippet{ext}"
        snippet_file.write_text(req.code, encoding="utf-8")
        output = tmp_path / "result.json"
        argv = build_scan_argv(
            scanner_path=SCANNER,
            source_dir=src_dir,
            output_file=output,
            workers=1,
        )
        try:
            result = run_isolated_process(
                argv,
                env=build_isolated_env(tmp_path),
                timeout_seconds=30,
                cwd=tmp_path,
                memory_limit_bytes=1024 * 1024 * 1024,
            )
        except IsolationError as exc:
            status = 504 if exc.code == "scan_timed_out" else 500
            raise HTTPException(status, exc.code) from None
        if result.returncode not in (0, 1) or not output.is_file():
            raise HTTPException(500, "scan_failed")
        try:
            report = json.loads(output.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise HTTPException(500, "scan_failed") from None
    findings = report.get("findings", [])[:100]
    try:
        enforce_evidence_integrity(findings)
    except IsolationError as exc:
        raise HTTPException(500, exc.code) from None
    cleaned = []
    for f in findings:
        item = {
            k: f[k]
            for k in ("rule", "severity", "confidence", "evidence", "status", "algorithm", "mode", "key_bits", "flags", "line")
            if k in f
        }
        if f.get("detail"):
            item["untrusted_detail"] = clean(str(f["detail"]), 300)
        cleaned.append(item)
    return {
        "source": "scanner_ephemeral",
        "persisted": False,
        "findings": cleaned,
    }
