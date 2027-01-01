# Oracle VM Operations, Log Rotation, and CD Setup

Keep **`mcp/`** and **`oss-build/`** on **separate Oracle VMs** so hosted MCP runtime infrastructure never shares Docker sockets, networks, volumes, or signing credentials with `oss-build`.

## 1. Host Docker Log Limits (`daemon.json`)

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

Both Compose stacks (`mcp/compose.production.yml` and `oss-build/docker-compose.yml`) also declare `driver: local` with `max-size` / `max-file` bounds. Using `local` prevents JSON metadata bloat and auto-rotates compressed logs while keeping `docker logs` working. If an unmanaged log ever grows on a live container, use `sudo truncate -s 0 "$(docker inspect --format='{{.LogPath}}' <container>)"`—never `rm`.

## 2. Weekly Safe Prune Timer

Install [`prune-docker.sh`](prune-docker.sh) at `/usr/local/bin/prune-docker.sh` (`chmod 0755`) and run it weekly via cron (`sudo crontab -e`):

```cron
0 3 * * 0 /usr/local/bin/prune-docker.sh >> /var/log/encrypp-docker-prune.log 2>&1
```

This prunes stopped containers, unused images older than 7 days (`168h`), BuildKit cache older than 7 days, and systemd journals older than 14 days—**and never runs `--volumes`**, preserving `dbdata`, `research_dbdata`, `pgdata`, and `publishstate`.

## 3. Clean `feature` → `main` CD Wiring

1. Develop on feature branches (`feature/*`) and open a PR into `main` so `.github/workflows/backend-ci.yml` verifies tests, lockfiles, Compose specs, and Docker builds.
2. On each Oracle VM, place the host env file outside the Git checkout (`/etc/encrypp/mcp.env.production` or `/etc/encrypp/oss-build.env`) and copy [`deploy-stack.sh`](deploy-stack.sh) to `/usr/local/bin/deploy-stack.sh` (`chmod 0755`).
3. Create a dedicated SSH deploy key restricted via `authorized_keys`:
   ```text
   command="/usr/local/bin/deploy-stack.sh",no-port-forwarding,no-x11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA...
   ```
4. When ready to enable automated CD in `.github/workflows/deploy-oracle.yml`, set repository variable `ORACLE_DEPLOY_ENABLED=true` and add the host/SSH secrets for whichever VM (`ORACLE_MCP_*`, `ORACLE_OSS_BUILD_*`) you want updated on merges to `main`.
