# Server-Only Gap Finder Rules Extension Point

The deterministic gap finder (`services/analyzer/mcp_analyzer/gap_finder.py`)
runs exclusively inside the hosted analyzer container and is never shipped in
the distributed Go scanner.

## Built-in Default vs Private Rules

- Without `GAP_FINDER_RULES_DIR`, the engine uses a small set of conservative
  generic structural rules (`rule_source: "generic_builtin"`) covering:
  `constants`, `structural_bitwise`, `unknown_library`, `custom_implementation`,
  and `embedded_material`.
- To supply proprietary rules privately, mount a read-only directory containing
  one or more `.json` files via `GAP_FINDER_RULES_DIR`.

## Rule File Schema (`schema_version: "1"`)

```json
{
  "schema_version": "1",
  "rules_version": "private-2026.12.1",
  "rules": [
    {
      "id": "private.category.descriptive_name",
      "category": "constants",
      "severity": "medium",
      "confidence": "low",
      "reason": "Human-readable explanation shown in lead provenance.",
      "pattern": "regex_pattern_here",
      "secondary_pattern": "optional_second_hint_regex",
      "min_hits": 1,
      "extensions": [".c", ".h", ".go", ".py"]
    }
  ]
}
```

## Safety & Integrity Guarantees
- **Never emits `verified`**: every lead is labeled `"unverified investigation lead"` with `evidence: "lead"`.
- **No internal ID exposure**: callers never receive `id`, raw regexes, or thresholds.
- **Bounded execution**: enforces file count, file size, regex timeout budget, max leads, and excerpt redaction (PEM blocks, long hex/base64, control/bidi characters).
- **Schema validation**: invalid JSON, unsupported `schema_version`, invalid regex, or disallowed categories fail closed.
