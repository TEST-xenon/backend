"""Runs the scanner's own release tool as a dry run: commit and version checks, gofmt, go vet, go test, the six-platform
build and the verification, exactly as the real release would, but with a throwaway key and nothing deployed.

The release logic stays in the scanner repository (tools/publish, tools/release). This file only starts it, reads its log
and turns the result into a verdict. It treats the source it runs as untrusted: no secret exists in this container."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from encrypp_common.publishlog import parse_steps, tail_of

from .keys import make_throwaway_key
from .seed import seed_site

log = logging.getLogger("builder")
RUN_TIMEOUT_SECONDS = 3300           # the whole dry run; the orchestrator waits a little longer
TOOL_BUILD_TIMEOUT_SECONDS = 600
# The five stages a dry run must finish, by the start of the name the release tool gives them.
REQUIRED = ("Commit checks", "Address and version checks", "Tests", "Build", "Verify")


@dataclass
class Result:
    kind: str                         # passed | failed (a verdict on the release) | error (trouble on our side: retry)
    reason: str = ""
    steps: list[dict] = field(default_factory=list)
    tail: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.kind == "passed"


def judge(code: int, log_text: str) -> Result:
    steps, tail = parse_steps(log_text), tail_of(log_text)
    if "(rehearsal)" in log_text:
        # The throwaway key needs rehearsal mode, which turns some hard failures into warnings. A real release would
        # fail on those, so here they fail too.
        return Result("failed", "the release gate or address check reported a problem that only rehearsal mode tolerates",
                      steps, tail)
    bad = next((s for s in steps if s["result"] == "failed"), None)
    if bad:
        return Result("failed", f"{bad['name']} failed", steps, tail)
    if code != 0:
        return Result("failed", "the release tool stopped with an error", steps, tail)
    done = {s["name"] for s in steps if s["result"] == "ok"}
    missing = [r for r in REQUIRED if not any(n.startswith(r) for n in done)]
    if missing:
        return Result("failed", f"the release tool did not finish: {', '.join(missing)}", steps, tail)
    return Result("passed", "", steps, tail)


class Runner:
    def __init__(self, state: Path, work: Path, base_url: str, *, run: Callable = subprocess.run,
                 seed: Callable = seed_site, make_key: Callable = make_throwaway_key) -> None:
        self.state, self.work, self.base = state, work, base_url
        self._run, self._seed, self._make_key = run, seed, make_key

    def _env(self, key: Path, pub: str) -> dict[str, str]:
        e = {k: os.environ[k] for k in ("PATH", "LANG") if k in os.environ}
        e.update({
            "HOME": str(self.state / "home"), "GOCACHE": str(self.state / "gocache"), "GOPATH": str(self.state / "gopath"),
            "GOTMPDIR": str(self.state / "tmp"), "GOTOOLCHAIN": "local", "TMPDIR": str(self.state / "tmp"),
            "GIT_TERMINAL_PROMPT": "0", "CGO_ENABLED": "0",
            "PUBLISH_BASE_URL": self.base, "PUBLISH_STATE": str(self.state / "publish-state"),
            "ENCRYP_SIGNING_KEY": str(key), "PUBLISH_REHEARSAL": "1", "PUBLISH_EXTRA_KEYS": pub,
        })
        if os.environ.get("PUBLISH_FRONTEND_DIR"):
            e["PUBLISH_FRONTEND_DIR"] = os.environ["PUBLISH_FRONTEND_DIR"]
        if os.environ.get("PUBLISH_EDGE_DIR"):
            e["PUBLISH_EDGE_DIR"] = os.environ["PUBLISH_EDGE_DIR"]
        return e

    def dry_run(self, checkout: str, version: str, summary: str) -> Result:
        src_in = self.work / checkout
        if not src_in.is_dir():
            return Result("error", "the checkout is not on the shared work volume")
        scratch = self.state / "scratch"
        pstate = self.state / "publish-state"
        keydir = self.state / "keys"
        try:
            for d in ("home", "gocache", "gopath", "tmp"):
                (self.state / d).mkdir(parents=True, exist_ok=True)
            for d in (scratch, pstate, keydir):
                shutil.rmtree(d, ignore_errors=True)
            keydir.mkdir(parents=True, mode=0o700)
            src = scratch / "src"
            shutil.copytree(src_in, src)                      # the shared volume stays read-only
            try:
                self._seed(self.base, pstate / "site")
            except Exception as exc:                          # network or unexpected live files: ours to retry
                log.warning("could not fetch the live data (%s)", type(exc).__name__)
                return Result("error", "could not fetch the live data to build on")
            key, pub = self._make_key(keydir)
            env = self._env(key, pub)
            tool = self.state / "publish"
            built = self._run(["go", "build", "-o", str(tool), "./tools/publish"], cwd=src, env=env, capture_output=True,
                              text=True, errors="replace", timeout=TOOL_BUILD_TIMEOUT_SECONDS, check=False)
            if built.returncode != 0:
                return Result("failed", "the release tool of this tag does not build", [], tail_of(built.stdout + built.stderr))
            done = self._run([str(tool), "release", "-version", version, "-summary", summary, "-dry-run"], cwd=src, env=env,
                             capture_output=True, text=True, errors="replace", timeout=RUN_TIMEOUT_SECONDS, check=False)
            return judge(done.returncode, done.stdout + "\n" + done.stderr)
        except subprocess.TimeoutExpired:
            return Result("error", "the run took too long and was stopped")
        except (OSError, subprocess.CalledProcessError) as exc:
            log.warning("run could not start (%s)", type(exc).__name__)
            return Result("error", "the sandbox could not start the run")
        finally:
            for d in (scratch, pstate / "staging", pstate / "build", keydir):     # big files and the throwaway key
                shutil.rmtree(d, ignore_errors=True)
