#!/bin/sh
# Runs once, when the database is first created. Passwords are read from secret files, never from the command line.
set -eu
api=$(tr -d '\r\n' < /run/secrets/db_api_password)
adm=$(tr -d '\r\n' < /run/secrets/db_admin_password)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE mcp_owner NOLOGIN;
CREATE ROLE api_app LOGIN PASSWORD '$api';
CREATE ROLE admin_app LOGIN PASSWORD '$adm';
SQL
