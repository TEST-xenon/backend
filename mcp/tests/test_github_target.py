"""Unit tests for strict GitHub repository target parsing."""
from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
import sys

import pytest

API_DIR = Path(__file__).resolve().parents[1] / "services" / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from mcp_api.github_target import (  # noqa: E402
    MAX_TARGET_URL_LENGTH,
    GitHubTarget,
    parse_github_target,
)


@pytest.mark.parametrize(
    ("raw", "expected_owner", "expected_repo", "expected_url"),
    [
        (
            "https://github.com/octocat/hello-world",
            "octocat",
            "hello-world",
            "https://github.com/octocat/hello-world",
        ),
        (
            "https://github.com/octocat/hello-world/",
            "octocat",
            "hello-world",
            "https://github.com/octocat/hello-world",
        ),
        (
            "https://github.com/octocat/hello-world.git",
            "octocat",
            "hello-world",
            "https://github.com/octocat/hello-world",
        ),
        (
            "https://www.github.com/octocat/hello-world",
            "octocat",
            "hello-world",
            "https://github.com/octocat/hello-world",
        ),
        (
            "https://www.github.com/octocat/hello-world/",
            "octocat",
            "hello-world",
            "https://github.com/octocat/hello-world",
        ),
        (
            "https://www.github.com/octocat/hello-world.git",
            "octocat",
            "hello-world",
            "https://github.com/octocat/hello-world",
        ),
        # Safe personal and org names
        (
            "https://github.com/a/b",
            "a",
            "b",
            "https://github.com/a/b",
        ),
        (
            "https://github.com/google-deepmind/my_repo.v2",
            "google-deepmind",
            "my_repo.v2",
            "https://github.com/google-deepmind/my_repo.v2",
        ),
        (
            "https://github.com/Org123/Service-API-2026",
            "Org123",
            "Service-API-2026",
            "https://github.com/Org123/Service-API-2026",
        ),
        (
            "https://github.com/my-org/.github",
            "my-org",
            ".github",
            "https://github.com/my-org/.github",
        ),
        (
            f"https://github.com/{'a' * 39}/{'b' * 100}",
            "a" * 39,
            "b" * 100,
            f"https://github.com/{'a' * 39}/{'b' * 100}",
        ),
    ],
)
def test_valid_github_targets(
    raw: str, expected_owner: str, expected_repo: str, expected_url: str
) -> None:
    target = parse_github_target(raw)
    assert isinstance(target, GitHubTarget)
    assert target.owner == expected_owner
    assert target.repo == expected_repo
    assert target.canonical_url == expected_url
    assert target.canonical_url == f"https://github.com/{expected_owner}/{expected_repo}"


def test_target_is_immutable() -> None:
    target = parse_github_target("https://www.github.com/octocat/hello-world.git")
    with pytest.raises(FrozenInstanceError):
        target.owner = "other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        target.repo = "other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        target.canonical_url = "https://evil.example/a/b"  # type: ignore[misc]


@pytest.mark.parametrize(
    "raw",
    [
        # Empty and missing parts
        "",
        "https://github.com/",
        "https://github.com/octocat",
        "https://github.com/octocat/",
        "https://github.com//hello-world",
        "https://github.com/octocat//hello-world",
        "https://github.com/octocat/hello-world//",
        "https://github.com/octocat/.git",
        # Extra paths / refs / suffixes
        "https://github.com/octocat/hello-world/tree/main",
        "https://github.com/octocat/hello-world/blob/main/README.md",
        "https://github.com/octocat/hello-world/archive/refs/heads/main.zip",
        "https://github.com/octocat/hello-world/issues/1",
        "https://github.com/octocat/hello-world.git/",
        "https://github.com/octocat/hello-world.git.git",
        # Scheme variations and protocol-relative forms
        "http://github.com/octocat/hello-world",
        "HTTPS://github.com/octocat/hello-world",
        "git://github.com/octocat/hello-world.git",
        "ssh://git@github.com/octocat/hello-world.git",
        "git@github.com:octocat/hello-world.git",
        "file:///etc/passwd",
        "//github.com/octocat/hello-world",
        "github.com/octocat/hello-world",
        "https:/github.com/octocat/hello-world",
        "https:///github.com/octocat/hello-world",
        # Userinfo and SSRF-like host confusion
        "https://user@github.com/octocat/hello-world",
        "https://user:pass@github.com/octocat/hello-world",
        "https://github.com@evil.example/octocat/hello-world",
        "https://evil.example@github.com/octocat/hello-world",
        "https://github.com/octocat@evil.example/hello-world",
        # Ports
        "https://github.com:443/octocat/hello-world",
        "https://github.com:80/octocat/hello-world",
        "https://www.github.com:443/octocat/hello-world",
        "https://github.com:/octocat/hello-world",
        "https://github.com/octocat/hello-world:443",
        # Queries and fragments
        "https://github.com/octocat/hello-world?tab=readme",
        "https://github.com/octocat/hello-world?",
        "https://github.com/octocat/hello-world#readme",
        "https://github.com/octocat/hello-world#",
        "https://github.com/octocat/hello-world/?a=1#b",
        # Percent encoding and backslashes
        "https://github.com/octocat/hello%2dworld",
        "https://github.com/%6fctocat/hello-world",
        "https://github.com/octocat/..%2fother",
        "https://github.com\\octocat\\hello-world",
        "https://github.com/octocat\\hello-world",
        "https://github.com/octocat/hello-world\\",
        "https://github.com\\@evil.example/a/b",
        # Lookalike and unauthorized hosts
        "https://GITHUB.COM/octocat/hello-world",
        "https://Github.com/octocat/hello-world",
        "https://WWW.GITHUB.COM/octocat/hello-world",
        "https://github.com.evil.example/octocat/hello-world",
        "https://www.github.com.evil.example/octocat/hello-world",
        "https://evil-github.com/octocat/hello-world",
        "https://sub.github.com/octocat/hello-world",
        "https://api.github.com/repos/octocat/hello-world",
        "https://raw.githubusercontent.com/octocat/hello-world",
        "https://127.0.0.1/octocat/hello-world",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/octocat/hello-world",
        "https://[::1]/octocat/hello-world",
        # Leading-dash and dot / dotdot names
        "https://github.com/-octocat/hello-world",
        "https://github.com/octocat/-hello-world",
        "https://github.com/octocat-/hello-world",
        "https://github.com/./hello-world",
        "https://github.com/../hello-world",
        "https://github.com/octocat/.",
        "https://github.com/octocat/..",
        "https://github.com/octocat/foo..bar",
        "https://github.com/foo..bar/hello-world",
        # Whitespace, control characters, and Unicode
        " https://github.com/octocat/hello-world",
        "https://github.com/octocat/hello-world ",
        "https://github.com/octocat/hello world",
        "https://github.com/octocat/hello-world\n",
        "https://github.com/octocat/hello-world\r\n",
        "https://github.com/octocat/hello-world\t",
        "https://github.com/octocat/hello-world\x00",
        "https://github.com/\u200boctocat/hello-world",
        "https://g\u0456thub.com/octocat/hello-world",
        "https://github.com/octocat/h\u00e9llo",
        # Overlong values
        f"https://github.com/{'a' * 40}/repo",
        f"https://github.com/owner/{'b' * 101}",
        f"https://github.com/owner/{'b' * MAX_TARGET_URL_LENGTH}",
    ],
)
def test_invalid_github_targets_rejected(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_github_target(raw)


@pytest.mark.parametrize(
    "bad_input",
    [
        None,
        123,
        b"https://github.com/octocat/hello-world",
        ["https://github.com/octocat/hello-world"],
        {"url": "https://github.com/octocat/hello-world"},
    ],
)
def test_non_string_inputs_rejected(bad_input: object) -> None:
    with pytest.raises(ValueError):
        parse_github_target(bad_input)  # type: ignore[arg-type]
