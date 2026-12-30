"""A clean, read-only checkout of one tag. Nothing from the checkout is ever run here."""

from __future__ import annotations

import base64
import os
import shutil
import stat
import subprocess
from pathlib import Path

from .version import TAG_RE

GIT_TIMEOUT_SECONDS = 600


class CheckoutError(RuntimeError):
    pass


def _remove(path: Path) -> None:
    """Delete a folder; git marks its object files read-only, which Windows refuses to delete."""
    def writable_then_retry(func, name, _exc):
        os.chmod(name, stat.S_IWRITE)
        func(name)
    shutil.rmtree(path, onexc=writable_then_retry)


def _git(dest: Path, *args: str, env: dict[str, str]) -> str:
    try:
        done = subprocess.run(["git", "-C", str(dest), *args], env=env, capture_output=True, text=True,
                              timeout=GIT_TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired as exc:
        raise CheckoutError("git timed out") from exc
    if done.returncode != 0:
        raise CheckoutError(f"git {args[0]} failed")      # git's own message may echo the address; keep it out
    return done.stdout.strip()


def checkout_tag(remote: str, tag: str, expected_commit: str, work_root: Path, token: str | None = None,
                 allowed_protocols: str = "https") -> Path:
    """Fetch only `tag`, confirm it is still the commit GitHub reported, check it out detached.
    The token goes to git through the environment, never on a command line."""
    if not TAG_RE.match(tag):
        raise CheckoutError("not a release tag")
    dest = work_root / f"{tag}-{expected_commit[:12]}"
    if dest.exists():
        _remove(dest)
    dest.mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "HOME", "USERPROFILE", "TEMP", "TMP")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_ALLOW_PROTOCOL": allowed_protocols, "GIT_TEMPLATE_DIR": ""})
    if token and remote.startswith("https://"):
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraHeader",
                    "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"})
    _git(dest, "init", "-q", env=env)
    _git(dest, "fetch", "-q", "--depth", "1", "--no-tags", remote, f"+refs/tags/{tag}:refs/tags/{tag}", env=env)
    commit = _git(dest, "rev-parse", f"refs/tags/{tag}^{{commit}}", env=env)
    if commit != expected_commit:
        raise CheckoutError("the tag moved: it no longer points at the commit GitHub reported")
    _git(dest, "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", commit, env=env)
    return dest
