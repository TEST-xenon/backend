"""Reading the log of the scanner's release tool (`publish`). Used by every service that runs it."""

from __future__ import annotations

import re

TAIL_LINES = 25
MAX_LINE_CHARS = 300
STEP_RE = re.compile(r"^\S+\s+== (.+): (ok|failed|skipped) \((.+)\)\s*$")


def parse_steps(log_text: str) -> list[dict]:
    """The finished stages, in order: {"name", "result": ok|failed|skipped, "took"}."""
    steps = []
    for line in log_text.splitlines():
        m = STEP_RE.match(line.rstrip("\r"))
        if m:
            steps.append({"name": m.group(1)[:120], "result": m.group(2), "took": m.group(3)})
    return steps


def tail_of(log_text: str) -> list[str]:
    lines = [ln.rstrip("\r ")[:MAX_LINE_CHARS] for ln in log_text.splitlines() if ln.strip()]
    return lines[-TAIL_LINES:]
