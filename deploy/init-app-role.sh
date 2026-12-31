#!/bin/sh
# Runs once, when the database is created. The web and worker processes sign in with this role;
# "db migrate" gives it access to the data, but it can never change the schema or the audit log.
password=$(cat /run/secrets/app_db_password) || exit 1
[ -n "$password" ] || { echo "app_db_password is empty" >&2; exit 1; }
psql -v ON_ERROR_STOP=1 -v password="$password" -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
CREATE ROLE sha_app LOGIN PASSWORD :'password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 80;
REVOKE ALL ON DATABASE sha FROM PUBLIC;
GRANT CONNECT ON DATABASE sha TO sha_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
