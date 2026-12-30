"""Tests for deterministic server-only gap-finder engine and rule schema validation."""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "analyzer"))

from mcp_analyzer.gap_finder import RuleSchemaError, load_ruleset, run_gap_finder


def test_gap_finder_detects_all_categories_and_redacts_excerpts(tmp_path: Path) -> None:
    (tmp_path / "constants.c").write_text(
        "static const uint8_t tbl[] = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01};\n",
        encoding="utf-8",
    )
    (tmp_path / "round.go").write_text(
        "func customCipherRound(x uint32) uint32 {\n  y := (x<<7 | x>>25) ^ 0x9e3779b9\n  return y\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "lib.py").write_text(
        "import nacl.secret\n",
        encoding="utf-8",
    )
    (tmp_path / "embedded.yml").write_text(
        "key: |\n  -----BEGIN PRIVATE KEY-----\n  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n  -----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    result = run_gap_finder(tmp_path, ruleset=load_ruleset(None))
    cats = {ld["category"] for ld in result["leads"]}
    assert "constants" in cats
    assert "structural_bitwise" in cats
    assert "unknown_library" in cats
    assert "custom_implementation" in cats
    assert "embedded_material" in cats

    for lead in result["leads"]:
        assert lead["label"] == "unverified investigation lead"
        assert lead["evidence"] == "lead"
        assert lead["evidence"] != "verified"
        assert "internal_id" not in lead
        assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ" not in lead["excerpt_redacted"]
        assert lead["provenance"]["rule_source"] == "generic_builtin"
        assert lead["provenance"]["signal_reasons"]


def test_gap_finder_dedupes_existing_findings_and_bounds_leads(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import nacl.secret\n", encoding="utf-8")
    res_full = run_gap_finder(tmp_path, ruleset=load_ruleset(None))
    assert res_full["total_leads"] == 1

    res_deduped = run_gap_finder(
        tmp_path,
        ruleset=load_ruleset(None),
        existing_finding_locations={("a.py", 1)},
    )
    assert res_deduped["total_leads"] == 0

    (tmp_path / "b.py").write_text("import tweetnacl\n", encoding="utf-8")
    res_capped = run_gap_finder(tmp_path, ruleset=load_ruleset(None), max_leads=1)
    assert res_capped["total_leads"] == 1
    assert res_capped["truncated"] is True


def test_gap_finder_private_rule_schema_validation(tmp_path: Path) -> None:
    good_dir = tmp_path / "good"
    good_dir.mkdir()
    (good_dir / "rules.json").write_text(
        json.dumps({
            "schema_version": "1",
            "rules_version": "private-test-1",
            "rules": [{
                "id": "priv.test.1",
                "category": "constants",
                "severity": "medium",
                "confidence": "low",
                "reason": "Test fixture rule match.",
                "pattern": r"MAGIC_CUSTOM_CIPHER_TOKEN",
                "extensions": [".py"],
            }],
        }),
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "x.py").write_text("TAG = 'MAGIC_CUSTOM_CIPHER_TOKEN'\n", encoding="utf-8")
    res = run_gap_finder(src, ruleset=load_ruleset(good_dir))
    assert res["rules_version"] == "private-test-1"
    assert res["rule_source"] == "private_rules"
    assert res["total_leads"] == 1

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "rules.json").write_text(json.dumps({"schema_version": "99", "rules": []}), encoding="utf-8")
    with pytest.raises(RuleSchemaError):
        load_ruleset(bad_dir)
