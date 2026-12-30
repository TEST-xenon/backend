"""Read-only questions to GitHub, asked with the build service's own token. The webhook is never trusted for these."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

API = "https://api.github.com"
TIMEOUT_SECONDS = 15.0
PAGE_SIZE = 100
MAX_PAGES = 10
HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "encrypp-build"}


@dataclass(frozen=True)
class TagInfo:
    commit: str         # the commit the tag points at
    annotated: bool
    note: str           # first line of the tag message ("" for a lightweight tag)


class GitHub:
    def __init__(self, repo: str, token: str, client: httpx.Client | None = None, api: str = API) -> None:
        self._repo, self._api = repo, api.rstrip("/")
        self._http = client or httpx.Client(timeout=TIMEOUT_SECONDS)
        self._headers = {**HEADERS, "Authorization": f"Bearer {token}"}

    def _get(self, path: str, **params):
        return self._http.get(f"{self._api}/repos/{self._repo}{path}", headers=self._headers, params=params or None)

    def tag_info(self, tag: str) -> TagInfo | None:
        """None when the tag does not exist. Raises on any other trouble."""
        ref = self._get(f"/git/ref/tags/{tag}")
        if ref.status_code == 404:
            return None
        ref.raise_for_status()
        obj = ref.json()["object"]
        if obj["type"] == "commit":
            return TagInfo(commit=obj["sha"], annotated=False, note="")
        if obj["type"] != "tag":
            raise ValueError("tag points at an unexpected object")
        full = self._get(f"/git/tags/{obj['sha']}")
        full.raise_for_status()
        data = full.json()
        if data["object"]["type"] != "commit":
            raise ValueError("tag does not point at a commit")
        note = (data.get("message") or "").strip().split("\n", 1)[0]
        return TagInfo(commit=data["object"]["sha"], annotated=True, note=note)

    def is_on_branch(self, commit: str, branch: str) -> bool:
        """True when `commit` is main itself or an ancestor of it."""
        reply = self._get(f"/compare/{commit}...{branch}")
        reply.raise_for_status()
        return reply.json()["status"] in ("ahead", "identical")

    def tag_names(self) -> list[str]:
        names: list[str] = []
        for page in range(1, MAX_PAGES + 1):
            reply = self._get("/tags", per_page=PAGE_SIZE, page=page)
            reply.raise_for_status()
            batch = reply.json()
            names += [t["name"] for t in batch]
            if len(batch) < PAGE_SIZE:
                break
        return names
