#!/bin/sh
# Prepares the rehearsal inputs (Git Bash, Docker running). Touches nothing real; the scanner repo is only read.
#   $1 = scanner repository folder (default D:/Encryp/Encryp)    $2 = scratch folder (default D:/Encryp/_rehearsal_tmp)
set -eu
export MSYS_NO_PATHCONV=1
REAL="${1:-D:/Encryp/Encryp}"; T="${2:-D:/Encryp/_rehearsal_tmp}"; HERE="$(cd "$(dirname "$0")" && pwd)"
rm -rf "$T"; mkdir -p "$T" "$HERE/secrets"
# 1. a copy of the scanner at its current state (uncommitted work included, committed only in the copy), tagged v0.9.0
git clone -q "$REAL" "$T/co"
git -C "$REAL" status --porcelain | cut -c4- | while read -r f; do
  if [ -e "$REAL/$f" ]; then
    mkdir -p "$T/co/$(dirname "$f")"; cp -r "$REAL/$f" "$T/co/$f"
  else
    rm -rf "$T/co/$f"
  fi
done
if [ "${REHEARSAL_FIX_EXPORT_PRIVACY:-0}" = "1" ] && [ -f "$T/co/CHANGELOG.md" ]; then
  python -c "from pathlib import Path; p = Path('$T/co/CHANGELOG.md'); p.write_text(p.read_text(encoding='utf-8').replace(' See \`_workspace/research/CODEX-GAPS-REPORT-2026-12-29.md\` for verified scope and remaining gaps.', ''), encoding='utf-8')"
fi
git -C "$T/co" add -A
git -C "$T/co" -c user.name=Rehearsal -c user.email=r@example.test -c commit.gpgsign=false commit -q --allow-empty -m "Rehearsal commit"
COMMIT=$(git -C "$T/co" rev-parse HEAD)
git clone -q --bare "$T/co" "$T/remote.git"
git -C "$T/remote.git" -c user.name=Rehearsal -c user.email=r@example.test -c tag.gpgsign=false tag -a v0.9.0 -m "Rehearsal release" "$COMMIT"
TAGOBJ=$(git -C "$T/remote.git" rev-parse refs/tags/v0.9.0)
# 2. throwaway signing key and the other rehearsal secrets
SEED=$(python -c "import secrets;print(secrets.token_hex(32))")
printf '%s\n' "$SEED" > "$HERE/secrets/signing_primary"
printf 'rehearsal-dummy-token\n' > "$HERE/secrets/github_token"; : > "$HERE/secrets/cloudflare_api_token"; : > "$HERE/secrets/public_repo_key"
if [ -n "${REHEARSAL_DISCORD_RELEASES_FILE:-}" ] && [ -s "${REHEARSAL_DISCORD_RELEASES_FILE}" ]; then
  cp "${REHEARSAL_DISCORD_RELEASES_FILE}" "$HERE/secrets/discord_releases_webhook"
elif [ -s "$HERE/test-secrets/discord_releases_webhook" ]; then
  cp "$HERE/test-secrets/discord_releases_webhook" "$HERE/secrets/discord_releases_webhook"
elif [ "${REHEARSAL_ALLOW_FAKE_DISCORD:-0}" = "1" ]; then
  printf 'http://fakediscord:8080/releases\n' > "$HERE/secrets/discord_releases_webhook"
else
  echo "missing test Discord releases webhook: populate $HERE/test-secrets/discord_releases_webhook or set REHEARSAL_DISCORD_RELEASES_FILE" >&2
  exit 1
fi
if [ -n "${REHEARSAL_DISCORD_ALERTS_FILE:-}" ] && [ -s "${REHEARSAL_DISCORD_ALERTS_FILE}" ]; then
  cp "${REHEARSAL_DISCORD_ALERTS_FILE}" "$HERE/secrets/discord_alerts_webhook"
elif [ -s "$HERE/test-secrets/discord_alerts_webhook" ]; then
  cp "$HERE/test-secrets/discord_alerts_webhook" "$HERE/secrets/discord_alerts_webhook"
elif [ "${REHEARSAL_ALLOW_FAKE_DISCORD:-0}" = "1" ]; then
  printf 'http://fakediscord:8080/alerts\n' > "$HERE/secrets/discord_alerts_webhook"
else
  echo "missing test Discord alerts webhook: populate $HERE/test-secrets/discord_alerts_webhook or set REHEARSAL_DISCORD_ALERTS_FILE" >&2
  exit 1
fi
PUB=$(python -c "
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K
from cryptography.hazmat.primitives import serialization as s
print(K.from_private_bytes(bytes.fromhex('$SEED')).public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex())")
printf 'R_COMMIT=%s\nR_TAGOBJ=%s\nR_PUB=%s\n' "$COMMIT" "$TAGOBJ" "$PUB" > "$HERE/.env.rehearsal"
# 2b. the stand-in site starts as a copy of what is public now (release.json, VERSION, signed data), read-only
python -c "
import httpx
from pathlib import Path
from builder.seed import seed_site
live = Path('$T/live')
seed_site('https://oss.encrypp.com', live)
(live / 'VERSION').write_bytes(httpx.get('https://oss.encrypp.com/VERSION', timeout=30).content)
"
# 3. volumes: the git remote, the stand-in site (the live copy), the public repository, the publisher's live copy
P="${REHEARSAL_PROJECT:-encrypp-backend}"
for v in remote pages publicrepo publishstate buildwork; do docker volume create "${P}_$v" >/dev/null; done
docker run --rm -v "${P}_remote:/r" -v "$T/remote.git:/src:ro" --entrypoint sh alpine/git -c "cp -a /src/. /r/ && chown -R 10001 /r"
docker run --rm -v "${P}_pages:/r" -v "$T/live:/src:ro" --entrypoint sh alpine/git -c "cp -a /src/. /r/ && chown -R 10001 /r"
docker run --rm -v "${P}_publishstate:/r" -v "$T/live:/src:ro" --entrypoint sh alpine/git -c "mkdir -p /r/publish-state/site /r/publish-state/releases/20260101-000000-adopted && cp -a /src/. /r/publish-state/site/ && cp -a /src/. /r/publish-state/releases/20260101-000000-adopted/ && chown -R 10001 /r"
docker run --rm -v "${P}_publicrepo:/r" --entrypoint sh alpine/git -c "git init -q --bare /r && chown -R 10001 /r"
echo "prepared: commit ${COMMIT%${COMMIT#????????????}}"
