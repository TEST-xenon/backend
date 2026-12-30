"""Local benchmark harness for Encrypp MCP analyzer & gap finder.

Measures real wall-clock timings on local directories; never fabricates numbers.
Usage:
    python scripts/benchmark.py --target /path/to/fixture --runs 3 --out bench.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import statistics
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "analyzer"))
from mcp_analyzer.gap_finder import load_ruleset, run_gap_finder  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="Local directory to benchmark")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--out", default="", help="Optional JSON output path")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.is_dir():
        print(f"error: target directory does not exist: {target}", file=sys.stderr)
        return 2

    ruleset = load_ruleset(None)
    timings_ms: list[float] = []
    last_result: dict = {}
    for _ in range(max(1, args.runs)):
        t0 = time.perf_counter()
        last_result = run_gap_finder(target, ruleset=ruleset)
        timings_ms.append(round((time.perf_counter() - t0) * 1000, 2))

    report = {
        "benchmark": "gap_finder_local",
        "target_name": target.name,
        "runs": len(timings_ms),
        "timings_ms": timings_ms,
        "median_ms": round(statistics.median(timings_ms), 2),
        "files_scanned": last_result.get("files_scanned", 0),
        "leads_found": last_result.get("total_leads", 0),
        "rules_version": last_result.get("rules_version"),
        "note": "Local measurement only; not a production capacity claim.",
    }
    encoded = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
