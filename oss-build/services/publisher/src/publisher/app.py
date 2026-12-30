"""Publisher (internal network only). One run at a time; a second request while busy gets 409.

  POST /release {checkout, version, summary, grant}   sign through the signer, deploy, live check, update test, rollback
  POST /export  {checkout, version}                   clean source and tag to the public repository
"""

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
GRANT_PATTERN = r"^[A-Za-z0-9_-]{20,100}$"
log = logging.getLogger("publisher")
PASSTHROUGH = ("PUBLISH_DEPLOYER", "PUBLISH_DEPLOY_DIR", "PUBLISH_REHEARSAL", "PUBLISH_EXTRA_KEYS")   # rehearsal compose file only


class ReleaseRequest(BaseModel):
    checkout: str = Field(pattern=CHECKOUT_PATTERN)
    version: str = Field(pattern=VERSION_PATTERN)
    summary: str = Field(pattern=SUMMARY_PATTERN)
    grant: str = Field(pattern=GRANT_PATTERN)


class ExportRequest(BaseModel):
    checkout: str = Field(pattern=CHECKOUT_PATTERN)
    version: str = Field(pattern=VERSION_PATTERN)


def _answer(res) -> JSONResponse:
    return JSONResponse({"kind": res.kind, "reason": res.reason, "steps": res.steps, "tail": res.tail,
                         "rolled_back": getattr(res, "rolled_back", False)})


def create_app(runner: Runner, public_repo: str = "", git_name: str = "", git_email: str = "") -> FastAPI:
    app = FastAPI(title="publisher", docs_url=None, redoc_url=None, openapi_url=None)
    busy = threading.Lock()

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/release")
    def release(req: ReleaseRequest) -> JSONResponse:
        if not busy.acquire(blocking=False):
            return JSONResponse({"kind": "error", "reason": "busy"}, status_code=409)
        try:
            log.info("release %s started", req.version)
            res = runner.release(req.checkout, req.version, req.summary, req.grant)
            log.info("release %s: %s", req.version, res.kind)
            return _answer(res)
        finally:
            busy.release()

    @app.post("/export")
    def export(req: ExportRequest) -> JSONResponse:
        if not busy.acquire(blocking=False):
            return JSONResponse({"kind": "error", "reason": "busy"}, status_code=409)
        try:
            if not public_repo:
                return JSONResponse({"kind": "error", "reason": "PUBLIC_REPO_URL is not set"})
            res = runner.export(req.checkout, req.version, public_repo, git_name, git_email)
            log.info("export %s: %s", req.version, res.kind)
            return _answer(res)
        finally:
            busy.release()

    return app


def main() -> FastAPI:          # uvicorn --factory publisher.app:main
    import os
    logs.setup("publisher")
    runner = Runner(Path(config.env("STATE_DIR", "/state")), Path(config.env("WORK_DIR", "/work")),
                    config.env("PUBLISH_BASE_URL", "https://oss.encrypp.com"), config.env("PUBLISH_PROJECT"),
                    config.env("SIGNER_URL", "http://signer:8080"),
                    secrets=lambda name: config.read_secret(name, required=False),
                    extra_env={k: os.environ[k] for k in PASSTHROUGH if k in os.environ})
    return create_app(runner, os.environ.get("PUBLIC_REPO_URL", ""), os.environ.get("PUBLIC_GIT_NAME", ""),
                      os.environ.get("PUBLIC_GIT_EMAIL", ""))
