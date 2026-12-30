"""The release worker. One request at a time, fully automatic from tag to public repository.

Stages: 1 trigger (webhook queue + daily check), 2 verify with GitHub and check out the tag, 3-5 checks, six-platform
build and verification (a dry run in the `builder`, which holds no secrets), 6 sign (through the `signer`, under a grant
that exists only for this release) and deploy (the `publisher`: Cloudflare, live check, update test, rollback),
7 export of the clean source to the public repository (last, and retried if it fails), 8 reports to Discord.

There is no approval step (owner decision). The gates are: the tag exists, is annotated and on main (checked with GitHub),
its version is higher than the live one, the checks and build pass, and the signer signs only for that release.
"""

from __future__ import annotations

import logging
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import httpx

from encrypp_common.notify import Notifier

from .builder_client import BuilderBusy, BuilderClient
from .clients import PublisherClient, SignerClient
from .checkout import CheckoutError, checkout_tag
from .github import GitHub
from .store import BuildStore
from .version import fetch_live, parse_tag

log = logging.getLogger("oss-build")
DAILY_EVERY = timedelta(hours=24)
POLL_SECONDS = 5.0
KEEP_CHECKOUTS_SECONDS = 14 * 24 * 3600
MAX_ATTEMPTS = 3                   # a release that fails this often needs a person
DAILY_RETRY_SECONDS = 3600.0       # after a failed daily check: try again in an hour, alert once
BRANCH = "main"
SUMMARY_MAX_CHARS = 200
TAIL_IN_ALERT = 8
TAIL_ALERT_CHARS = 900


class Rejected(Exception):
    """A policy answer: this request must not be built. Final."""


class Worker:
    def __init__(self, store: BuildStore, github: GitHub, notifier: Notifier, builder: BuilderClient,
                 signer: SignerClient, publisher: PublisherClient, *, public_url: str, live_version: Callable[[], tuple],
                 repo: str, remote: str, work_root: Path, token: str | None, allowed_protocols: str = "https",
                 clock=time.monotonic) -> None:
        self.store, self.gh, self.notify, self.builder = store, github, notifier, builder
        self.signer, self.publisher, self.public_url = signer, publisher, public_url
        self.live_version, self.remote, self.work_root = live_version, remote.format(repo=repo), work_root
        self.token, self.protocols = token, allowed_protocols
        self._clock, self._retry_at, self._alerted = clock, 0.0, False

    # ---- stage 1b: the daily check ------------------------------------------------------------------------
    def daily_check(self) -> None:
        if self._clock() < self._retry_at or not self.store.daily_due(DAILY_EVERY):
            return
        try:
            live = self.live_version()
            known = self.store.known_tags()
            new = [t for t in self.gh.tag_names() if (v := parse_tag(t)) and v > live and t not in known]
            added = [t for t in new if self.store.add_daily(t)]
        except (httpx.HTTPError, ValueError, KeyError):
            log.warning("daily check could not finish")
            self._retry_at = self._clock() + DAILY_RETRY_SECONDS
            if not self._alerted:
                self._alerted = True
                self.notify.send("alerts", "Daily release check could not finish (GitHub or the live site was unreachable or refused the token). It will retry every hour.")
            return
        self._alerted = False
        again = self.store.requeue_failed(MAX_ATTEMPTS)
        self.retry_exports()
        self.prune_checkouts()
        self.store.daily_done()
        log.info("daily check: %d new, %d retried", len(added), again)

    # ---- stage 2: verify and check out ------------------------------------------------------------------------
    def _verify(self, req: dict) -> tuple[str, str]:
        tag = req["tag"]
        version = parse_tag(tag)
        if version is None:
            raise Rejected("not a release tag")
        info = self.gh.tag_info(tag)
        if info is None:
            raise Rejected("GitHub does not have that tag")
        if not info.annotated:
            raise Rejected("the tag is not annotated")
        if req["sha"] and req["sha"] != info.commit:
            raise Rejected("the tag does not point at the commit the webhook announced")
        if not self.gh.is_on_branch(info.commit, BRANCH):
            raise Rejected(f"the tagged commit is not on {BRANCH}")
        live = self.live_version()                        # raises on trouble: the request fails, never passes
        if version <= live:
            raise Rejected("the version is not higher than the live one")
        return info.commit, info.note

    def process(self, req: dict) -> None:
        rid, tag = req["id"], req["tag"]
        self.notify.send("releases", f"Release {tag}: started.")
        started = datetime.now(timezone.utc)
        step = "verify"
        try:
            commit, note = self._verify(req)
            self.store.record_step(rid, "verify", "ok", note, started)
            step, started = "checkout", datetime.now(timezone.utc)
            path = checkout_tag(self.remote, tag, commit, self.work_root, self.token, self.protocols)
            self.store.record_step(rid, "checkout", "ok", path.name, started)
            if not note:
                raise Rejected("the tag has no message (the first line is the release note)")
            step, started = "build and checks", datetime.now(timezone.utc)
            answer = self.builder.dry_run(path.name, tag[1:], note[:SUMMARY_MAX_CHARS])
            for s_ in answer.get("steps", []):
                self.store.record_step(rid, s_["name"], "ok" if s_["result"] != "failed" else "failed", s_["took"], started)
            if answer["kind"] == "error":
                raise CheckoutError(answer.get("reason", "builder error"))
            if answer["kind"] == "failed":
                tail = " | ".join(answer.get("tail", [])[-TAIL_IN_ALERT:])[:TAIL_ALERT_CHARS]
                raise Rejected(f"{answer.get('reason', 'the build failed')}. Last lines: {tail}")
            step, started = "sign and deploy", datetime.now(timezone.utc)
            self.notify.send("releases", f"Release {tag}: checks and build passed at {commit[:12]}; signing and deploying.")
            grant = self.signer.open_grant(tag[1:])
            try:
                shipped = self.publisher.release(path.name, tag[1:], note[:SUMMARY_MAX_CHARS], grant)
            finally:
                self.signer.revoke(grant)
            for s_ in shipped.get("steps", []):
                self.store.record_step(rid, s_["name"], "ok" if s_["result"] != "failed" else "failed", s_["took"], started)
            if shipped["kind"] != "passed":
                back = " The last deployment was put back." if shipped.get("rolled_back") else ""
                unknown = " The live state is unknown: check the site." if shipped["kind"] == "error" else ""
                reason = shipped.get("reason", "the release failed")
                self.store.record_step(rid, step, "failed", reason, started)
                self.store.finish(rid, "failed", reason)
                tail = " | ".join(shipped.get("tail", [])[-TAIL_IN_ALERT:])[:TAIL_ALERT_CHARS]
                self.notify.send("alerts", f"Release {tag} failed at sign and deploy: {reason}.{back}{unknown} Last lines: {tail}")
                return
        except Rejected as why:
            self.store.record_step(rid, step, "failed", str(why), started)
            self.store.finish(rid, "rejected", str(why))
            self.notify.send("alerts", f"Release {tag} rejected: {why}")
            return
        except (CheckoutError, BuilderBusy, httpx.HTTPError, ValueError, KeyError) as exc:
            reason = f"{step} failed ({type(exc).__name__})"
            self.store.record_step(rid, step, "failed", reason, started)
            self.store.finish(rid, "failed", reason)
            self.notify.send("alerts", f"Release {tag} failed at {step}. It will be retried by the next daily check.")
            return
        self.store.mark_deployed(rid, path.name, note)
        names = ", ".join(f"{x['name'].split(' (')[0]} {x['took']}" for x in shipped.get("steps", []))
        self.notify.send("releases", f"Release {tag} is live at {self.public_url}. Steps: {names}.")
        self.export(rid, tag, path.name)

    # ---- stage 7: the public repository, last -------------------------------------------------------------------
    def export(self, rid: int, tag: str, checkout: str) -> None:
        try:
            done = self.publisher.export(checkout, tag[1:])
        except (BuilderBusy, httpx.HTTPError, ValueError, KeyError) as exc:
            done = {"kind": "error", "reason": f"export failed ({type(exc).__name__})", "steps": [], "tail": []}
        started = datetime.now(timezone.utc)
        if done["kind"] == "passed":
            self.store.record_step(rid, "export", "ok", "public repository updated", started)
            self.store.finish(rid, "published", "live and exported")
            self.notify.send("releases", f"Release {tag}: the public repository has the source and the tag.")
            return
        reason = done.get("reason", "the export failed")
        self.store.record_step(rid, "export", "failed", reason, started)
        self.notify.send("alerts", f"Release {tag} is live, but the public export failed: {reason}. It will be retried by the next daily check.")

    def prune_checkouts(self) -> None:
        """Old checkouts are only needed while a live release waits for its export."""
        keep = {r["checkout"] for r in self.store.export_pending()}
        cutoff = time.time() - KEEP_CHECKOUTS_SECONDS
        for d in self.work_root.glob("v*-*") if self.work_root.is_dir() else []:
            if d.name not in keep and d.is_dir() and d.stat().st_mtime < cutoff:
                shutil.rmtree(d, ignore_errors=True)

    def retry_exports(self) -> None:
        for r in self.store.export_pending():
            self.export(r["id"], r["tag"], r["checkout"])

    # ---- loop ----------------------------------------------------------------------------------------------------
    def run_once(self) -> bool:
        self.daily_check()
        req = self.store.claim_next()
        if req is None:
            return False
        self.process(req)
        return True

    def run_forever(self) -> None:           # pragma: no cover - the loop itself
        for tag in self.store.fail_interrupted():
            self.notify.send("alerts", f"Release {tag} was interrupted by a restart. Check the live site before it is retried.")
        while True:
            try:
                if not self.run_once():
                    time.sleep(POLL_SECONDS)
            except Exception:                # a bad request must not stop the worker
                log.exception("worker error")
                time.sleep(POLL_SECONDS)


def main() -> None:                          # pragma: no cover - wiring
    from encrypp_common import config, db, logs

    logs.setup("oss-build")
    token = config.read_secret("github_token")
    repo = config.env("GITHUB_REPO")
    live_url = config.env("LIVE_VERSION_URL", "https://oss.encrypp.com/VERSION")
    worker = Worker(BuildStore(db.connect("build_app", "db_build_password")), GitHub(repo, token, api=config.env("GITHUB_API_URL", "https://api.github.com")), Notifier(),
                    BuilderClient(config.env("BUILDER_URL", "http://builder:8080")),
                    SignerClient(config.env("SIGNER_URL", "http://signer:8080"), config.read_secret("signer_admin_secret")),
                    PublisherClient(config.env("PUBLISHER_URL", "http://publisher:8080")),
                    public_url=config.env("PUBLISH_BASE_URL", "https://oss.encrypp.com"),
                    live_version=lambda: fetch_live(live_url), repo=repo,
                    remote=config.env("GIT_REMOTE", "https://github.com/{repo}.git"),
                    work_root=Path(config.env("WORK_DIR", "/work")), token=token,
                    allowed_protocols=config.env("GIT_ALLOWED_PROTOCOLS", "https"))
    worker.run_forever()


if __name__ == "__main__":                   # pragma: no cover
    main()
