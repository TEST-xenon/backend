# Encrypp backend workspace

This repository contains four backend folders. Run each Compose stack
from its own directory. They have separate databases, networks, volumes, and
secret files; production MCP must run on infrastructure separate from the
release signing service.

| Folder | Purpose | Configuration | Compose entry point |
|---|---|---|---|
| [`oss-build/`](oss-build/README.md) | Scanner release pipeline: webhook, build, signing, publishing, notifications | `oss-build/.env.example`, `oss-build/secrets/` | `oss-build/docker-compose.yml` |
| [`mcp/`](mcp/README.md) | Hosted MCP application and production deployment | `mcp/.env.production.example`, host-supplied secret files | `mcp/compose.production.yml` |
| [`mcp-development/`](mcp-development/README.md) | Local Docker development stack, sample data, demo, and dev-only tooling (Encrypp developers only) | `mcp-development/.env.example`, `mcp-development/secrets/` | `mcp-development/compose.yml` |
| [`feedback-worker/`](feedback-worker/README.md) | Standalone Cloudflare Worker + D1 backend for `encrypp-inv feedback` (not deployed) | `feedback-worker/wrangler.toml`, `feedback-worker/SETUP.md` | *(Cloudflare Worker, no Compose)* |

`oss-build/services/oss-build/` is the release coordinator inside the release
stack. The other release services remain separate containers because their
credentials and network permissions differ.

Each Python stack manages its own isolated dependencies and lockfile with `uv`
(`mcp/pyproject.toml` + `mcp/uv.lock` → `mcp/.venv/`, and
`oss-build/pyproject.toml` + `oss-build/uv.lock` → `oss-build/.venv/`).
Multi-stage Dockerfiles build from those lockfiles, and Oracle VM sizing,
Docker `local` log limits, weekly image/cache pruning, and `feature` → `main`
restricted CD live under [`ops/oracle/`](ops/oracle/README.md).
