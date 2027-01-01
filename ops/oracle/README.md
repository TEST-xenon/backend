# Oracle VM Operations, Sizing, Log Rotation, and CD Setup

Keep **`mcp/`** and **`oss-build/`** on **separate Oracle VMs** so hosted MCP runtime infrastructure never shares Docker sockets, networks, volumes, or signing credentials with `oss-build`.

## 1. Measured Docker Footprint & Oracle VM Sizing

Measured locally on Linux x86_64 Docker (`29.8.1`) with multi-stage `uv` images:

| Stack | Images & Sizes | Idle RAM (Measured) | Burst Limit (Compose) | Recommended Oracle VM |
|---|---|---|---|---|
| **`mcp/` (core)** | `api` 262 MB, `fetcher` 202 MB (`fetcher-hosted` 342 MB), `analyzer` 296 MB (+ Postgres) | **~183 MiB** (`27.5s` startup to healthy) | `analyzer` 4 GiB, `fetcher` 2 GiB, `checkout` tmpfs 2 GiB | **>= 2 OCPUs / 8–12 GB RAM, 50 GB+ disk** (e.g. Oracle A1 Flex). *Do not use 1 GB Micro.* |
| **`mcp/` (`research` profile)** | Adds `research-ingest` 219 MB + `research-db` Postgres | Adds Postgres + ingest footprint | `research-db` 512 MiB, `research-ingest` 256 MiB | Enabled only with `--profile research` + `RESEARCH_ENABLED=true`. |
| **`oss-build/`** | `gateway` 231 MB, `notifier` 231 MB, `signer` 255 MB, `oss-build` 329 MB, `builder` 940 MB, `publisher` 1.28 GB (+ Postgres) | **~194 MiB** (`15.3s` startup to healthy) | `builder` 4 GiB (2 CPUs), `publisher` 4 GiB (2 CPUs) | **>= 4 OCPUs / 8–12 GB RAM, 50 GB+ disk** for 6-platform Go cross-builds. |

> **Why disk pruning matters:** Even with lean images (~1.3 GB for `mcp`, ~3.3 GB for `oss-build`), local BuildKit cache grew to **21.67 GB (20.03 GB reclaimable)** across rebuilds. Always enable the `local` log caps and weekly prune job below on Oracle's boot volume.

## 2. Host Docker Log Limits (`daemon.json`)

Install [`daemon.json`](daemon.json) at `/etc/docker/daemon.json` and restart Docker (`sudo systemctl restart docker`):

```json
{
  "log-driver": "local",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "live-restore": true
}
```

Both Compose stacks (`mcp/compose.production.yml` and `oss-build/docker-compose.yml`) also declare `driver: local` with `max-size` / `max-file` bounds (max 30–50 MB per container). Using `local` prevents JSON metadata bloat and auto-rotates compressed logs while keeping `docker logs` working. If an unmanaged log ever grows on a live container, use `sudo truncate -s 0 "$(docker inspect --format='{{.LogPath}}' <container>)"`—never `rm`.

## 3. Weekly Safe Prune Timer

Install [`prune-docker.sh`](prune-docker.sh) at `/usr/local/bin/prune-docker.sh` (`chmod 0755`) and run it weekly via cron (`sudo crontab -e`):

```cron
0 3 * * 0 /usr/local/bin/prune-docker.sh >> /var/log/encrypp-docker-prune.log 2>&1
```

This prunes stopped containers, unused images older than 7 days (`168h`), BuildKit cache older than 7 days, and systemd journals older than 14 days—**and never runs `--volumes`**, preserving `dbdata`, `research_dbdata`, `pgdata`, and `publishstate`.

## 4. Clean `feature` → `main` CD Wiring

1. Develop on feature branches (`feature` / `feature/*`) and open a PR into `main` so `.github/workflows/backend-ci.yml` verifies tests, lockfiles, Compose specs, and Docker builds.
2. On each Oracle VM, place the host env file outside the Git checkout (`/etc/encrypp/mcp.env.production` or `/etc/encrypp/oss-build.env`) and copy [`deploy-stack.sh`](deploy-stack.sh) to `/usr/local/bin/deploy-stack.sh` (`chmod 0755`).
3. Create a dedicated SSH deploy key restricted via `authorized_keys`:
   ```text
   command="/usr/local/bin/deploy-stack.sh",no-port-forwarding,no-x11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA...
   ```
4. When ready to enable automated CD in `.github/workflows/deploy-oracle.yml`, set repository variable `ORACLE_DEPLOY_ENABLED=true` and add the host/SSH secrets for whichever VM (`ORACLE_MCP_*`, `ORACLE_OSS_BUILD_*`) you want updated on merges to `main`.
