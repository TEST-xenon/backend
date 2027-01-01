"""Dedicated background scan & research-outbox worker entrypoint.

Runs scan queue claiming, fetcher/analyzer orchestration, lease recovery, and
research outbox flushing in a separate container/process from the HTTP API so
public web request handling stays isolated from job execution and checkout state.
"""
from __future__ import annotations

import asyncio
import os
import signal

from mcp_api.app import (
    WORKER_COUNT,
    _state,
    audit_log,
    close_default_db_pool,
    recover_interrupted_scans,
    validate_startup_config,
    worker,
)


async def run_worker() -> None:
    cfg_check = validate_startup_config(os.environ)
    if cfg_check["warnings"]:
        audit_log.warning("Worker config warnings", extra={"audit_fields": {"count": len(cfg_check["warnings"])}})
    if not cfg_check["ok"] and os.environ.get("ENCRYPP_ENV", "local").strip().lower() in ("production", "hosted", "staging"):
        raise RuntimeError("Invalid hosted worker configuration: " + "; ".join(cfg_check["errors"]))
    recover_interrupted_scans()
    shutdown_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, shutdown_event.set)
        except (NotImplementedError, RuntimeError):
            pass
    tasks = [asyncio.create_task(worker(i, shutdown_event)) for i in range(WORKER_COUNT)]
    try:
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        close_default_db_pool()


def main() -> None:
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
