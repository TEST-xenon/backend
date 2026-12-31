"""Rich Discord message formatters matching tools/publish/messages.go."""

from __future__ import annotations

from collections.abc import Sequence

MAX_LOG_CHARS = 700

_SYM_OK = "\u2713"
_SYM_FAIL = "\u2717"
_SYM_SKIP = "\u25cb"
_SYM_PTR = "\u25b8"

_PLAN_BLOCK = "\n".join(
    [
        "1  checks on the commit",
        "2  tests",
        "3  build and sign",
        "4  verify",
        "5  deploy",
        "6  live check",
        "7  update test",
        "8  save a copy for rollback",
    ]
)


def _code_block(text: str) -> str:
    safe = text.rstrip("\n").replace("```", "'''")
    return f"```\n{safe}\n```"


def _steps_block(steps: Sequence[dict]) -> str:
    if not steps:
        return ""
    names = [str(s.get("name", "")) for s in steps]
    width = max((len(n) for n in names), default=0)
    lines: list[str] = []
    for s in steps:
        result = s.get("result", "ok")
        mark = {"ok": _SYM_OK, "failed": _SYM_FAIL, "skipped": _SYM_SKIP}.get(result, _SYM_OK)
        name = str(s.get("name", ""))
        took = str(s.get("took", "0s"))
        note = str(s.get("note", "") or "").strip()
        line = f"{mark} {name.ljust(width)}  {took}"
        if note:
            line += f"  - {note}"
        lines.append(line)
    return _code_block("\n".join(lines))


def _format_duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    s = max(0, int(round(seconds)))
    if s < 60:
        return f"{s}s"
    return f"{s // 60}m {s % 60:02d}s"


def _meta_line(*parts: str) -> str:
    cleaned = [p for p in parts if p]
    return f"-# {' \u00b7 '.join(cleaned)}\n\n" if cleaned else "\n"


def format_release_started(tag: str, public_url: str, sha: str = "", source: str = "") -> str:
    version = tag[1:] if tag.startswith("v") else tag
    commit_part = f"commit {sha[:10]}" if sha else ""
    src_part = f"trigger {source}" if source else ""
    meta = _meta_line(commit_part, f"target {public_url}", src_part)
    return (
        f"## {_SYM_PTR} Release {version} started\n"
        f"{meta}"
        f"### Plan\n"
        f"{_code_block(_PLAN_BLOCK)}\n"
        "The source goes to the public repository afterwards, only if everything passed."
    )


def format_checks_passed(tag: str, commit: str, steps: Sequence[dict]) -> str:
    meta = _meta_line(f"commit {commit[:10]}", "signing and deploying")
    body = f"## {_SYM_PTR} Release {tag}: checks and build passed\n{meta}"
    blk = _steps_block(steps)
    if blk:
        body += f"### Dry-run steps\n{blk}"
    return body.rstrip()


def format_release_live(
    tag: str,
    summary: str,
    commit: str,
    public_url: str,
    steps: Sequence[dict],
    elapsed_seconds: float | None = None,
) -> str:
    version = tag[1:] if tag.startswith("v") else tag
    took_part = f"took {_format_duration(elapsed_seconds)}" if elapsed_seconds is not None else ""
    meta = _meta_line(took_part, f"commit {commit[:10]}")
    lines = [
        f"## {_SYM_OK} release-{version} is live at {public_url}",
        meta.rstrip("\n"),
        "### Release",
        f"{_SYM_PTR} Change: {summary}",
        f"{_SYM_PTR} Live at: {public_url}",
    ]
    blk = _steps_block(steps)
    if blk:
        lines.extend(["", "### Steps", blk])
    lines.append("-# A copy was saved, so `rollback` can put the previous version back.")
    return "\n".join(lines)


def format_export_succeeded(
    tag: str,
    steps: Sequence[dict],
    elapsed_seconds: float | None = None,
) -> str:
    took_part = f"took {_format_duration(elapsed_seconds)}" if elapsed_seconds is not None else ""
    meta = _meta_line(took_part)
    lines = [
        f"## {_SYM_OK} Source for {tag} is on the public repository",
        meta.rstrip("\n"),
        "### What was pushed",
        f"{_SYM_PTR} The public repository has the source and the tag (`{tag}`), on top of the existing history. Nothing was rewritten.",
        f"{_SYM_PTR} Nothing private was included: no keys, secrets files or internal notes (checked before the push).",
    ]
    blk = _steps_block(steps)
    if blk:
        lines.extend(["", "### Steps", blk])
    return "\n".join(lines)


def format_failure(
    title: str,
    reason: str,
    *,
    live_state: str = "",
    steps: Sequence[dict] = (),
    tail: Sequence[str] = (),
    elapsed_seconds: float | None = None,
) -> str:
    took_part = f"after {_format_duration(elapsed_seconds)}" if elapsed_seconds is not None else ""
    meta = _meta_line(took_part)
    lines = [
        f"## {_SYM_FAIL} {title}",
        meta.rstrip("\n"),
        "### Reason",
        reason,
    ]
    if live_state:
        lines.extend(["", "### Live site", live_state])
    blk = _steps_block(steps)
    if blk:
        lines.extend(["", "### Steps so far", blk])
    if tail:
        tail_text = "\n".join(str(line) for line in tail[-8:])[:MAX_LOG_CHARS]
        if tail_text.strip():
            lines.extend(["", "### Last log lines", _code_block(tail_text)])
    return "\n".join(lines)
