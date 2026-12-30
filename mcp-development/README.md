# Encrypp MCP Development Stack

Local Docker Compose environment, sample corpus, demo, and verification
scripts for **Encrypp developers only**.

> **Important:** This localhost stack (`127.0.0.1:8090`) is strictly for
> internal development and testing. It is **not** a customer local MCP product.
> Customer-facing MCP always runs on hosted Encrypp infrastructure, and desktop
> local folder scans run through the installed scanner's outbound desktop bridge.

## Prerequisites

- Docker Desktop (or Docker Engine + Compose v2)
- Python virtual environment at `..\.venv`
- Go toolchain (to build the Linux `amd64` scanner binary via `../mcp/scripts/get-scanner.py`)

## Setup and start

Run all commands from `backend/mcp-development/`:

```powershell
..\.venv\Scripts\python.exe scripts\make-secrets.py
..\.venv\Scripts\python.exe scripts\copy-samples.py
..\.venv\Scripts\python.exe ..\mcp\scripts\get-scanner.py
docker compose -f compose.yml up -d --build
```

- `secrets/` holds generated disposable local passwords and `local_invite` (ignored by Git).
- `samples/` holds copies of first-party sample projects without labels (ignored by Git).
- `db/init/40-local-invite.sh` seeds the one-time local invitation into Postgres on first DB init.
- `compose.yml` builds the production MCP services from `../mcp` and exposes `local-proxy` on `127.0.0.1:8090` using `MCP_AUTH_MODE=invite_key`.
- Copy `.env.example` to `.env` if you want to override local defaults.

## Demo and verification scripts

After the stack is healthy:

```powershell
..\.venv\Scripts\python.exe scripts\demo.py
..\.venv\Scripts\python.exe scripts\verify-accounts.py
..\.venv\Scripts\python.exe scripts\verify-samples.py
..\.venv\Scripts\python.exe scripts\verify-recovery.py
```

To mint an additional disposable invitation:

```powershell
docker compose -f compose.yml --profile admin run --rm admin python /app/admin.py invite "dev tester"
```

## Cleanup

Stop containers and remove the local Postgres volume:

```powershell
docker compose -f compose.yml down -v
```
