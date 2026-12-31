"""Tests for the Cloudflare edge Worker template migrated to backend/oss-build/edge."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

OSS_BUILD_ROOT = Path(__file__).resolve().parents[1]
EDGE_DIR = OSS_BUILD_ROOT / "edge"


def test_edge_worker_template_and_node_tests():
    for name in ("worker.js", "logic.js", "test.mjs", "wrangler.toml"):
        assert (EDGE_DIR / name).is_file(), f"missing {EDGE_DIR / name}"
    toml = (EDGE_DIR / "wrangler.toml").read_text(encoding="utf-8")
    for placeholder in ("__NAME__", "__ROUTES__", "__STRIP_PREFIX__", "__ASSETS__"):
        assert placeholder in toml

    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    res = subprocess.run([node, str(EDGE_DIR / "test.mjs")], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stdout + res.stderr
