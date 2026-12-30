"""Deterministic server-only cryptographic gap-finder engine.

Lives exclusively inside the hosted analyzer service (never in the distributed
Go scanner). Uses NO LLMs and NEVER emits ``verified`` evidence. Every lead is
labeled ``"unverified investigation lead"`` with bounded redacted excerpts and
explainable provenance.

By default ships only a small set of conservative generic structural rules.
Owners supply private proprietary rulesets by mounting a versioned JSON rule
directory via ``GAP_FINDER_RULES_DIR``.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import time
from typing import Any

from mcp_analyzer.isolation import sanitize_untrusted_text

SUPPORTED_SCHEMA_VERSION = "1"
ALLOWED_CATEGORIES = frozenset(
    {
        "constants",
        "structural_bitwise",
        "unknown_library",
        "custom_implementation",
        "embedded_material",
    }
)
ALLOWED_SEVERITIES = frozenset({"info", "low", "medium", "high"})
ALLOWED_CONFIDENCES = frozenset({"low", "medium"})
SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "vendor", "dist", "build"})

MAX_FILES_DEFAULT = 2_000
MAX_FILE_BYTES_DEFAULT = 256 * 1024
MAX_LEADS_DEFAULT = 200
MAX_EXCERPT_CHARS = 160
MAX_DURATION_SECONDS_DEFAULT = 30.0

_PEM_REDACT_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*", re.DOTALL)
_LONG_SECRET_RE = re.compile(r"(?:[0-9a-fA-F]{40,}|[A-Za-z0-9+/=]{44,})")


class RuleSchemaError(ValueError):
    """Raised when a gap-finder ruleset file fails schema validation."""


@dataclass(frozen=True, slots=True)
class CompiledRule:
    internal_id: str
    category: str
    severity: str
    confidence: str
    reason: str
    primary_regex: re.Pattern[str]
    secondary_regex: re.Pattern[str] | None
    extensions: frozenset[str]
    min_primary_hits: int
    source: str  # "generic_builtin" | "private_rules"


@dataclass(frozen=True, slots=True)
class LoadedRuleset:
    rules_version: str
    source: str
    rules: tuple[CompiledRule, ...]


GENERIC_BUILTIN_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "generic.constants.dense_hex_table",
        "category": "constants",
        "severity": "low",
        "confidence": "low",
        "reason": "Dense array of hexadecimal byte/word constants resembling a lookup table or round constant.",
        "pattern": r"(?:0x[0-9a-fA-F]{2,8}\s*,\s*){8,}0x[0-9a-fA-F]{2,8}",
        "min_hits": 1,
        "extensions": [".c", ".h", ".cc", ".cpp", ".go", ".py", ".js", ".ts", ".rs", ".java", ".cs"],
    },
    {
        "id": "generic.bitwise.rotl_xor_round",
        "category": "structural_bitwise",
        "severity": "low",
        "confidence": "low",
        "reason": "Combined bit-shift/rotate and XOR operations in a loop/round-like structure.",
        "pattern": r"(?:<<\s*\d+\s*\|.*>>\s*\d+|>>\s*\d+\s*\|.*<<\s*\d+)",
        "secondary_pattern": r"(?:\^=|(?<!\^)\^(?!\^))",
        "min_hits": 1,
        "extensions": [".c", ".h", ".cc", ".cpp", ".go", ".py", ".js", ".ts", ".rs", ".java", ".cs"],
    },
    {
        "id": "generic.unknown_lib.crypto_import_hint",
        "category": "unknown_library",
        "severity": "info",
        "confidence": "low",
        "reason": "Import/require reference to a library name suggesting cryptographic functionality.",
        "pattern": r"(?i)^\s*(?:import|from|require\s*\(|using|#include)\s+[^\n]{0,80}(?:cipher|nacl|sodium|tweetnacl|botan|mbedtls|wolfssl|ring|bcprov|pycryptodome|argon2|scrypt|blake|chacha|salsa|kyber|dilithium|falcon|sphincs)",
        "min_hits": 1,
        "extensions": [".c", ".h", ".cc", ".cpp", ".go", ".py", ".js", ".ts", ".rs", ".java", ".cs"],
    },
    {
        "id": "generic.custom.cipher_or_mac_impl",
        "category": "custom_implementation",
        "severity": "medium",
        "confidence": "low",
        "reason": "Function name suggests a custom cipher, hash, MAC, or KDF combined with bitwise mixing.",
        "pattern": r"(?i)\b(?:def|func|function|fn|static)\s+[a-z0-9_]*(?:encrypt|decrypt|cipher|hmac|pbkdf|scrypt|xor_?crypt|custom_?hash)[a-z0-9_]*\s*\(",
        "secondary_pattern": r"(?:\^|<<|>>)",
        "min_hits": 1,
        "extensions": [".c", ".h", ".cc", ".cpp", ".go", ".py", ".js", ".ts", ".rs", ".java", ".cs"],
    },
    {
        "id": "generic.embedded.pem_or_asn1_marker",
        "category": "embedded_material",
        "severity": "medium",
        "confidence": "medium",
        "reason": "Embedded PEM/key/certificate header marker detected inside a source or config file.",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?(?:PRIVATE KEY|PUBLIC KEY|CERTIFICATE|CERTIFICATE REQUEST)-----",
        "min_hits": 1,
        "extensions": [".c", ".h", ".cc", ".cpp", ".go", ".py", ".js", ".ts", ".rs", ".java", ".cs", ".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".env", ".txt", ".sh"],
    },
)


def _compile_rule_entry(entry: Mapping[str, Any], *, source: str) -> CompiledRule:
    if not isinstance(entry, Mapping):
        raise RuleSchemaError("Each rule entry must be an object.")
    rid = entry.get("id")
    if not isinstance(rid, str) or not rid.strip() or len(rid) > 100:
        raise RuleSchemaError("Rule 'id' must be a non-empty string (<= 100 chars).")
    category = entry.get("category")
    if category not in ALLOWED_CATEGORIES:
        raise RuleSchemaError(f"Rule '{rid}' has unsupported category: {category!r}.")
    severity = entry.get("severity", "low")
    if severity not in ALLOWED_SEVERITIES:
        raise RuleSchemaError(f"Rule '{rid}' has invalid severity: {severity!r}.")
    confidence = entry.get("confidence", "low")
    if confidence not in ALLOWED_CONFIDENCES:
        raise RuleSchemaError(f"Rule '{rid}' has invalid confidence: {confidence!r}.")
    reason = entry.get("reason")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 300:
        raise RuleSchemaError(f"Rule '{rid}' must provide a concise 'reason' string.")
    pattern = entry.get("pattern")
    if not isinstance(pattern, str) or not pattern or len(pattern) > 500:
        raise RuleSchemaError(f"Rule '{rid}' must provide a bounded regex 'pattern'.")
    try:
        primary_re = re.compile(pattern, re.MULTILINE)
    except re.error as exc:
        raise RuleSchemaError(f"Rule '{rid}' has invalid regex pattern: {exc}") from None

    sec_raw = entry.get("secondary_pattern")
    secondary_re: re.Pattern[str] | None = None
    if sec_raw is not None:
        if not isinstance(sec_raw, str) or not sec_raw or len(sec_raw) > 500:
            raise RuleSchemaError(f"Rule '{rid}' secondary_pattern must be a bounded string.")
        try:
            secondary_re = re.compile(sec_raw, re.MULTILINE)
        except re.error as exc:
            raise RuleSchemaError(f"Rule '{rid}' has invalid secondary_pattern: {exc}") from None

    min_hits = entry.get("min_hits", 1)
    if isinstance(min_hits, bool) or not isinstance(min_hits, int) or not 1 <= min_hits <= 50:
        raise RuleSchemaError(f"Rule '{rid}' min_hits must be an integer between 1 and 50.")

    exts_raw = entry.get("extensions", [])
    if not isinstance(exts_raw, list) or not all(isinstance(e, str) and e.startswith(".") for e in exts_raw):
        raise RuleSchemaError(f"Rule '{rid}' extensions must be a list of dotted strings.")

    return CompiledRule(
        internal_id=rid.strip(),
        category=str(category),
        severity=str(severity),
        confidence=str(confidence),
        reason=reason.strip(),
        primary_regex=primary_re,
        secondary_regex=secondary_re,
        extensions=frozenset(e.lower() for e in exts_raw),
        min_primary_hits=min_hits,
        source=source,
    )


def load_ruleset(rules_dir: Path | None = None) -> LoadedRuleset:
    """Load and validate a versioned ruleset from ``rules_dir`` or built-in generics."""
    if rules_dir is None:
        compiled = tuple(_compile_rule_entry(e, source="generic_builtin") for e in GENERIC_BUILTIN_RULES)
        return LoadedRuleset(rules_version="generic-1.0.0", source="generic_builtin", rules=compiled)

    if not rules_dir.is_dir():
        raise RuleSchemaError("Rules directory does not exist.")
    json_files = sorted(p for p in rules_dir.iterdir() if p.is_file() and p.suffix == ".json" and not p.is_symlink())
    if not json_files:
        raise RuleSchemaError("Rules directory contains no .json rule files.")

    version = "custom-1.0.0"
    compiled_list: list[CompiledRule] = []
    for jf in json_files:
        if jf.stat().st_size > 2_000_000:
            raise RuleSchemaError(f"Rule file {jf.name} exceeds 2 MB limit.")
        try:
            doc = json.loads(jf.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuleSchemaError(f"Rule file {jf.name} is not valid JSON: {exc}") from None
        if not isinstance(doc, Mapping):
            raise RuleSchemaError(f"Rule file {jf.name} must be a JSON object.")
        schema_ver = str(doc.get("schema_version", ""))
        if schema_ver != SUPPORTED_SCHEMA_VERSION:
            raise RuleSchemaError(f"Rule file {jf.name} has unsupported schema_version '{schema_ver}'.")
        if isinstance(doc.get("rules_version"), str) and doc["rules_version"].strip():
            version = doc["rules_version"].strip()
        rules_raw = doc.get("rules")
        if not isinstance(rules_raw, list):
            raise RuleSchemaError(f"Rule file {jf.name} must contain a 'rules' list.")
        for entry in rules_raw:
            compiled_list.append(_compile_rule_entry(entry, source="private_rules"))

    return LoadedRuleset(rules_version=version, source="private_rules", rules=tuple(compiled_list))


def load_ruleset_from_env() -> LoadedRuleset:
    raw_dir = os.environ.get("GAP_FINDER_RULES_DIR", "").strip()
    if raw_dir:
        return load_ruleset(Path(raw_dir))
    return load_ruleset(None)


def redact_excerpt(text: str) -> str:
    """Redact potential secret material and sanitize control/bidi characters."""
    redacted = _PEM_REDACT_RE.sub("[REDACTED_PEM_BLOCK]", text)
    redacted = _LONG_SECRET_RE.sub("[REDACTED_MATERIAL]", redacted)
    return sanitize_untrusted_text(redacted.strip(), limit=MAX_EXCERPT_CHARS)


def run_gap_finder(
    source_root: Path,
    *,
    ruleset: LoadedRuleset | None = None,
    existing_finding_locations: set[tuple[str, int]] | None = None,
    max_files: int = MAX_FILES_DEFAULT,
    max_file_bytes: int = MAX_FILE_BYTES_DEFAULT,
    max_leads: int = MAX_LEADS_DEFAULT,
    max_duration_seconds: float = MAX_DURATION_SECONDS_DEFAULT,
) -> dict[str, Any]:
    """Deterministically scan ``source_root`` and return bounded unverified leads."""
    active_ruleset = ruleset or load_ruleset_from_env()
    dedupe_existing = existing_finding_locations or set()
    started = time.monotonic()
    root_resolved = source_root.resolve()

    leads: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    files_scanned = 0
    truncated = False

    for current, dirnames, filenames in os.walk(source_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (Path(current) / d).is_symlink())
        for fname in sorted(filenames):
            if time.monotonic() - started >= max_duration_seconds:
                truncated = True
                break
            if files_scanned >= max_files or len(leads) >= max_leads:
                truncated = True
                break
            fpath = Path(current) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                resolved = fpath.resolve()
                rel = resolved.relative_to(root_resolved).as_posix()
                size = fpath.stat().st_size
            except (OSError, ValueError):
                continue
            if size == 0 or size > max_file_bytes:
                continue

            ext = fpath.suffix.lower()
            applicable = [r for r in active_ruleset.rules if not r.extensions or ext in r.extensions]
            if not applicable:
                continue

            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            files_scanned += 1
            safe_rel = sanitize_untrusted_text(rel, limit=400)

            for rule in applicable:
                if len(leads) >= max_leads:
                    truncated = True
                    break
                matches = list(rule.primary_regex.finditer(content))
                if len(matches) < rule.min_primary_hits:
                    continue
                if rule.secondary_regex is not None and not rule.secondary_regex.search(content):
                    continue
                first = matches[0]
                line_no = content.count("\n", 0, first.start()) + 1
                if (rel, line_no) in dedupe_existing or (safe_rel, line_no) in dedupe_existing:
                    continue
                dedupe_key = sha256(f"{safe_rel}:{line_no}:{rule.category}:{rule.reason[:32]}".encode("utf-8")).hexdigest()[:16]
                if dedupe_key in seen_keys:
                    continue
                seen_keys.add(dedupe_key)

                line_start = content.rfind("\n", 0, first.start()) + 1
                line_end = content.find("\n", first.end())
                if line_end == -1:
                    line_end = min(len(content), first.start() + MAX_EXCERPT_CHARS)
                snippet = content[line_start:min(line_end, line_start + MAX_EXCERPT_CHARS * 2)]

                leads.append(
                    {
                        "lead_id": dedupe_key,
                        "label": "unverified investigation lead",
                        "evidence": "lead",
                        "category": rule.category,
                        "severity": rule.severity,
                        "confidence": rule.confidence,
                        "file": safe_rel,
                        "line": line_no,
                        "excerpt_redacted": redact_excerpt(snippet),
                        "provenance": {
                            "rules_version": active_ruleset.rules_version,
                            "rule_source": rule.source,
                            "signal_reasons": [rule.reason],
                        },
                    }
                )
        if truncated:
            break

    return {
        "rules_version": active_ruleset.rules_version,
        "rule_source": active_ruleset.source,
        "files_scanned": files_scanned,
        "total_leads": len(leads),
        "truncated": truncated,
        "leads": leads,
    }
