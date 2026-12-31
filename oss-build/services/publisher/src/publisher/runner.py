"""Runs the scanner's own `publish release` (real: sign through the signer, deploy, live check, update test, rollback) and
`publish export` (clean source to the public repository). The release logic stays in the scanner; this file starts it,
reads its log and gives a verdict.

This container holds the deploy token and the public-repository key but NOT the signing key: signatures come from the
signer service, one release at a time, under a grant. The code of the tag runs here too (go test, go run), so a bad
dependency could take the deploy token. It still could not make an update users accept, because that needs a signature."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from encrypp_common.publishlog import parse_steps, tail_of

log = logging.getLogger("publisher")
RELEASE_TIMEOUT_SECONDS = 3300
EXPORT_TIMEOUT_SECONDS = 600
TOOL_BUILD_TIMEOUT_SECONDS = 600
ROLLBACK_MARK = "Putting the last deployment back"


@dataclass
class Result:
    kind: str                         # passed | failed (the tool said no) | error (our side: nothing was changed or unknown)
    reason: str = ""
    steps: list[dict] = field(default_factory=list)
    tail: list[str] = field(default_factory=list)
    rolled_back: bool = False

    @property
    def ok(self) -> bool:
        return self.kind == "passed"


def judge_release(code: int, log_text: str, version: str) -> Result:
    steps, tail = parse_steps(log_text), tail_of(log_text)
    rolled = ROLLBACK_MARK in log_text
    bad = next((s for s in steps if s["result"] == "failed"), None)
    if bad:
        return Result("failed", f"{bad['name']} failed", steps, tail, rolled)
    if code != 0:
        return Result("failed", "the release tool stopped with an error", steps, tail, rolled)
    if f"done: release-{version} is live" not in log_text:
        return Result("failed", "the release tool did not report the release as live", steps, tail, rolled)
    return Result("passed", "", steps, tail)


def judge_export(code: int, log_text: str) -> Result:
    steps, tail = parse_steps(log_text), tail_of(log_text)
    bad = next((s for s in steps if s["result"] == "failed"), None)
    if bad:
        return Result("failed", f"{bad['name']} failed", steps, tail)
    if code != 0 or not steps:
        return Result("failed", "the export tool stopped with an error", steps, tail)
    return Result("passed", "", steps, tail)


class Runner:
    def __init__(self, state: Path, work: Path, base_url: str, project: str, signer_url: str, *,
                 secrets: Callable[[str], str] = lambda name: "", extra_env: dict[str, str] | None = None,
                 run: Callable = subprocess.run, sign_client: str | None = None) -> None:
        self.state, self.work, self.base, self.project, self.signer_url = state, work, base_url, project, signer_url
        self._secret, self._extra, self._run = secrets, dict(extra_env or {}), run
        self._sign_client = sign_client or shutil.which("encrypp-sign-client") or "encrypp-sign-client"

    # ---- shared ----------------------------------------------------------------------------------------------
    def _env(self) -> dict[str, str]:
        e = {k: os.environ[k] for k in ("PATH", "LANG") if k in os.environ}
        e.update({
            "HOME": str(self.state / "home"), "GOCACHE": str(self.state / "gocache"), "GOPATH": str(self.state / "gopath"),
            "GOTMPDIR": str(self.state / "tmp"), "TMPDIR": str(self.state / "tmp"), "GOTOOLCHAIN": "local",
            "GIT_TERMINAL_PROMPT": "0", "CGO_ENABLED": "0", "WRANGLER_SEND_METRICS": "false",
            "PUBLISH_BASE_URL": self.base, "PUBLISH_PROJECT": self.project, "PUBLISH_STATE": str(self.state / "publish-state"),
        })
        if "PUBLISH_WRANGLER_VERSION" in os.environ:
            e["PUBLISH_WRANGLER_VERSION"] = os.environ["PUBLISH_WRANGLER_VERSION"]
        if os.environ.get("PUBLISH_FRONTEND_DIR"):
            e["PUBLISH_FRONTEND_DIR"] = os.environ["PUBLISH_FRONTEND_DIR"]
        if os.environ.get("PUBLISH_EDGE_DIR"):
            e["PUBLISH_EDGE_DIR"] = os.environ["PUBLISH_EDGE_DIR"]
        token = self._secret("cloudflare_api_token")
        if token:
            e["CLOUDFLARE_API_TOKEN"] = token
        if os.environ.get("CLOUDFLARE_ACCOUNT_ID"):
            e["CLOUDFLARE_ACCOUNT_ID"] = os.environ["CLOUDFLARE_ACCOUNT_ID"]
        e.update(self._extra)
        return e

    def _prepare(self, checkout: str) -> Path | None:
        """A private copy of the checkout. The on-main fact was checked against GitHub by the build service; the tool's own
        check needs a local `origin/main`, so it is set to this exact commit."""
        src_in = self.work / checkout
        if not src_in.is_dir():
            return None
        for d in ("home", "gocache", "gopath", "tmp"):
            (self.state / d).mkdir(parents=True, exist_ok=True)
        scratch = self.state / "scratch"
        shutil.rmtree(scratch, ignore_errors=True)
        src = scratch / "src"
        shutil.copytree(src_in, src)
        self._run(["git", "-C", str(src), "update-ref", "refs/remotes/origin/main", "HEAD"], check=True, capture_output=True)
        return src

    def _cleanup(self) -> None:
        for d in (self.state / "scratch", self.state / "keys", self.state / "publish-state" / "staging",
                  self.state / "publish-state" / "build"):
            shutil.rmtree(d, ignore_errors=True)

    def _build_tool(self, src: Path, env: dict[str, str]) -> Result | None:
        tool = self.state / "publish"
        built = self._run(["go", "build", "-o", str(tool), "./tools/publish"], cwd=src, env=env, capture_output=True,
                          text=True, errors="replace", timeout=TOOL_BUILD_TIMEOUT_SECONDS, check=False)
        if built.returncode != 0:
            return Result("failed", "the release tool of this tag does not build", [], tail_of(built.stdout + built.stderr))
        return None

    # ---- release ---------------------------------------------------------------------------------------------
    def release(self, checkout: str, version: str, summary: str, grant: str) -> Result:
        if not (self.state / "publish-state" / "site" / "release.json").is_file():
            return Result("error", "the server has no copy of the live site yet: seed it once (see the README)")
        try:
            src = self._prepare(checkout)
            if src is None:
                return Result("error", "the checkout is not on the shared work volume")
            env = self._env()
            env.update({"ENCRYP_SIGN_COMMAND": self._sign_client, "ENCRYP_SIGN_GRANT": grant, "SIGNER_URL": self.signer_url})
            if (bad := self._build_tool(src, env)) is not None:
                return bad
            done = self._run([str(self.state / "publish"), "release", "-version", version, "-summary", summary], cwd=src,
                             env=env, capture_output=True, text=True, errors="replace",
                             timeout=RELEASE_TIMEOUT_SECONDS, check=False)
            return judge_release(done.returncode, done.stdout + "\n" + done.stderr, version)
        except subprocess.TimeoutExpired:
            return Result("error", "the release took too long and was stopped; the live state is unknown, check it")
        except (OSError, subprocess.CalledProcessError) as exc:
            log.warning("release could not start (%s)", type(exc).__name__)
            return Result("error", "the sandbox could not start the release")
        finally:
            self._cleanup()

    # ---- export ----------------------------------------------------------------------------------------------
    def export(self, checkout: str, version: str, public_repo: str, git_name: str, git_email: str) -> Result:
        try:
            src = self._prepare(checkout)
            if src is None:
                return Result("error", "the checkout is not on the shared work volume")
            env = self._env()
            env.update({"PUBLIC_REPO_URL": public_repo, "PUBLIC_GIT_NAME": git_name, "PUBLIC_GIT_EMAIL": git_email})
            key = self._secret("public_repo_key")
            if key:
                keydir = self.state / "keys"
                keydir.mkdir(parents=True, mode=0o700, exist_ok=True)
                keyfile = keydir / "public_repo_key"
                keyfile.write_text(key.rstrip() + "\n", encoding="utf-8", newline="\n")
                keyfile.chmod(0o600)                       # ssh refuses a key other users can read
                env["PUBLIC_REPO_KEY"] = str(keyfile)
            if (bad := self._build_tool(src, env)) is not None:
                return bad
            done = self._run([str(self.state / "publish"), "export", "-version", version], cwd=src, env=env,
                             capture_output=True, text=True, errors="replace", timeout=EXPORT_TIMEOUT_SECONDS, check=False)
            return judge_export(done.returncode, done.stdout + "\n" + done.stderr)
        except subprocess.TimeoutExpired:
            return Result("error", "the export took too long and was stopped")
        except (OSError, subprocess.CalledProcessError) as exc:
            log.warning("export could not start (%s)", type(exc).__name__)
            return Result("error", "the sandbox could not start the export")
        finally:
            self._cleanup()
