#!/usr/bin/env bash
# Restricted SSH ForceCommand target for updating a single backend stack on Oracle.
# Authorize a deploy key in ~/.ssh/authorized_keys with:
#   command="/usr/local/bin/deploy-stack.sh",no-port-forwarding,no-x11-forwarding,no-agent-forwarding,no-pty <pubkey>
# Pass the target stack via SSH_ORIGINAL_COMMAND ("mcp" or "oss-build").
set -euo pipefail

STACK="${SSH_ORIGINAL_COMMAND:-${1:-}}"
REPO_DIR="${ENCRYPP_BACKEND_DIR:-/opt/encrypp/backend}"

case "${STACK}" in
  mcp)
    STACK_DIR="${REPO_DIR}/mcp"
    COMPOSE_ARGS=(-f compose.production.yml)
    ENV_FILE="/etc/encrypp/mcp.env.production"
    ;;
  oss-build)
    STACK_DIR="${REPO_DIR}/oss-build"
    COMPOSE_ARGS=(-f docker-compose.yml)
    ENV_FILE="/etc/encrypp/oss-build.env"
    ;;
  *)
    echo "Refusing unsupported stack target: '${STACK}'" >&2
    exit 64
    ;;
esac

if [ ! -f "${ENV_FILE}" ]; then
  echo "Missing production env file: ${ENV_FILE}" >&2
  exit 66
fi

git -C "${REPO_DIR}" fetch --prune origin main
git -C "${REPO_DIR}" checkout -f main
git -C "${REPO_DIR}" reset --hard origin/main

cd "${STACK_DIR}"
docker compose "${COMPOSE_ARGS[@]}" --env-file "${ENV_FILE}" config --quiet
docker compose "${COMPOSE_ARGS[@]}" --env-file "${ENV_FILE}" up -d --build --remove-orphans

# Clean dangling intermediate layers created by the rebuild without touching volumes.
docker image prune -f >/dev/null
echo "Updated ${STACK} cleanly at $(git -C "${REPO_DIR}" rev-parse --short HEAD)."
