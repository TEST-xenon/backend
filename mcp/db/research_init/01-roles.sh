#!/bin/sh
# Runs once when the separate private research database is created.
# Only research_ingest connects to this database (never AI clients, scanner, fetcher, or analyzer).
set -eu
ingest_pw=$(tr -d '\r\n' < /run/secrets/research_db_ingest_password)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE research_owner NOLOGIN;
CREATE ROLE research_ingest LOGIN PASSWORD '$ingest_pw';
SQL
