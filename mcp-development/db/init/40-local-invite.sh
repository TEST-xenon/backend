#!/bin/sh
# A one-time invitation for this local milestone only. The code stays in a local file.
set -eu
code=$(tr -d '\r\n' < /run/secrets/local_invite)
hash=$(printf %s "$code" | sha256sum | cut -d' ' -f1)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v code_hash="$hash" <<'SQL'
INSERT INTO mcp.invites (code_hash, label, expires_at)
VALUES (:'code_hash', 'local demo', now() + interval '7 days');
SQL
