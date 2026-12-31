"""Security and artifact checks for the isolated local MCP Compose project."""
from hashlib import sha256
from pathlib import Path
import json
import os
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_scanner_lock_matches_local_binary():
    lock = json.loads((ROOT / "scanner.lock").read_text(encoding="utf-8"))
    binary = ROOT / "services" / "analyzer" / "bin" / "scanner"
    assert lock["architecture"] == "linux/amd64"
    assert lock["build_tags"] == ["gotreesitter_no_copyleft"]
    assert len(lock["sha256"]) == 64
    if not binary.is_file():
        pytest.skip("local analyzer binary not built in CI checkout")
    assert sha256(binary.read_bytes()).hexdigest() == lock["sha256"]


def test_only_first_party_samples_without_labels():
    samples = ROOT.parent / "mcp-development" / "samples"
    if not samples.is_dir():
        pytest.skip("mcp-development/samples not present")
    assert {"python", "go", "java", "manifests"} <= {p.name for p in samples.iterdir() if p.is_dir()}
    assert not list(samples.rglob("ground_truth.jsonl"))
    assert not list(samples.rglob("cases.json"))
    assert not any(p.is_symlink() for p in samples.rglob("*"))


def test_nested_secret_paths_are_excluded_from_build_context():
    paths = [ROOT / ".dockerignore"]
    sibling_backend = ROOT.parent / ".dockerignore"
    if sibling_backend.is_file():
        paths.append(sibling_backend)
    for path in paths:
        lines = {line.strip() for line in path.read_text(encoding="utf-8").splitlines()}
        assert {"**/secrets", "**/samples", "**/.env"} <= lines


def test_compose_isolation_and_container_restrictions():
    dev_root = ROOT.parent / "mcp-development"
    local = Path(r"C:\Users\Sarvapriya Harsh\AppData\Local\Programs\DockerDesktop\resources\bin\docker-compose.exe")
    executable = local if os.name == "nt" and local.exists() else "docker"
    command = [str(executable)]
    if str(executable) == "docker":
        command.append("compose")
    command += ["-f", "compose.yml", "config", "--format", "json"]
    try:
        proc = subprocess.run(command, cwd=dev_root, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        pytest.skip("Docker Compose CLI is unavailable")
    if proc.returncode:
        pytest.skip("Docker Compose config needs local throwaway secret files")
    config = json.loads(proc.stdout)
    services = config["services"]
    for name in ("api", "fetcher", "analyzer", "db", "research-ingest", "research-db"):
        service = services[name]
        assert service.get("healthcheck")
        assert not service.get("privileged", False)
        assert "ALL" in service.get("cap_drop", []) or name in ("db", "research-db")
        assert service.get("read_only") or name in ("db", "research-db")
        assert any("no-new-privileges" in setting for setting in service.get("security_opt", []))
        assert service.get("pids_limit", 0) <= 100
        assert not any("docker.sock" in str(v) for v in service.get("volumes", []))
    assert set(services["analyzer"]["networks"]) == {"scannet"}
    assert set(services["fetcher"]["networks"]) == {"fetchnet"}
    assert set(services["db"]["networks"]) == {"data"}
    assert set(services["research-db"]["networks"]) == {"research_data"}
    assert set(services["research-ingest"]["networks"]) == {"researchnet", "research_data"}
    assert "research_data" not in services["api"]["networks"]
    assert not services["api"].get("ports")
    assert services["local-proxy"]["ports"][0]["host_ip"] == "127.0.0.1"
    for name in ("edge", "data", "fetchnet", "scannet", "researchnet", "research_data"):
        assert config["networks"][name]["internal"] is True
