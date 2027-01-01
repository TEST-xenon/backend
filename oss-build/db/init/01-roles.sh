#!/bin/sh
# Runs once, when the database is first created. Passwords are read from secret files, never from the command line.
set -eu
gw=$(tr -d '\r\n' < /run/secrets/db_gateway_password)
bd=$(tr -d '\r\n' < /run/secrets/db_build_password)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE gateway_app LOGIN PASSWORD '$gw';
CREATE ROLE build_app LOGIN PASSWORD '$bd';
SQL
