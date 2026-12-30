"""Builder service (internal network only): POST /run starts one dry run and answers when it is finished.
One run at a time; a second request while busy gets 409."""

from __future__ import annotations

import logging
import threading
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from encrypp_common import config, logs

from .runner import Runner

CHECKOUT_PATTERN = r"^v\d{1,4}\.\d{1,4}\.\d{1,4}-[0-9a-f]{12}$"
VERSION_PATTERN = r"^\d{1,4}\.\d{1,4}\.\d{1,4}$"
SUMMARY_PATTERN = r"^[^\x00-\x1f\x7f]{1,200}$"
log = logging.getLogger("builder")


class RunRequest(BaseModel):
    checkout: str = Field(pattern=CHECKOUT_PATTERN)
    version: str = Field(pattern=VERSION_PATTERN)
    summary: str = Field(pattern=SUMMARY_PATTERN)


def create_app(runner: Runner) -> FastAPI:
    app = FastAPI(title="builder", docs_url=None, redoc_url=None, openapi_url=None)
    busy = threading.Lock()

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/run")
    def run(req: RunRequest) -> JSONResponse:
        if not busy.acquire(blocking=False):
            return JSONResponse({"kind": "error", "reason": "busy"}, status_code=409)
        try:
            log.info("dry run %s started", req.checkout)
            res = runner.dry_run(req.checkout, req.version, req.summary)
            log.info("dry run %s: %s", req.checkout, res.kind)
            return JSONResponse({"kind": res.kind, "reason": res.reason, "steps": res.steps, "tail": res.tail})
        finally:
            busy.release()

    return app


def main() -> FastAPI:          # uvicorn --factory builder.app:main
    logs.setup("builder")
    runner = Runner(Path(config.env("STATE_DIR", "/state")), Path(config.env("WORK_DIR", "/work")),
                    config.env("PUBLISH_BASE_URL", "https://oss.encrypp.com"))
    return create_app(runner)
