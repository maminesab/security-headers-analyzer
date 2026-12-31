#!/bin/sh
# Replaces the whole database with a backup. Stop web and worker first (docs/DEPLOYMENT.md).
set -eu
name=$(basename "${1:?usage: restore.sh FILE --yes}")
PGPASSWORD="$(cat /run/secrets/owner_db_password)"
export PGPASSWORD
cd /backups
[ -f "$name" ] || { echo "no such backup: $name" >&2; exit 2; }
if [ -f "$name.sha256" ]; then
  sha256sum -c "$name.sha256"
else
  echo "WARNING: $name.sha256 is missing, so changes to the file since the backup go unnoticed" >&2
fi
pg_restore --list "$name" >/dev/null
users=$(psql -XAtc "SELECT count(*) FROM pg_stat_activity
  WHERE datname = current_database() AND usename = 'sha_app'")
[ "$users" = 0 ] || { echo "web or worker is still connected: stop them first" >&2; exit 2; }
[ "${2:-}" = --yes ] || { echo "this replaces all current data; repeat with --yes" >&2; exit 2; }
# The old schema goes first, so that nothing newer than the backup stays behind. COMMIT is only
# sent when the backup was read to its end: if anything fails, the current data stays as it is.
# Sessions are not brought back: a sign-out or a password reset since the backup must stay valid.
set -o pipefail
{
  echo "BEGIN; DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
  pg_restore --no-owner --exit-on-error --file=- "$name" &&
    echo "DELETE FROM public.sessions; COMMIT;"
} | psql -Xq -v ON_ERROR_STOP=1 >/dev/null
echo "restored $name; now run: docker compose up -d"
