#!/bin/sh
# Database backups: "once" makes one now, "loop" makes one every BACKUP_INTERVAL_HOURS,
# "check" is the health check, "list" shows what there is.
set -eu
umask 077
PGPASSWORD="$(cat /run/secrets/owner_db_password)"
export PGPASSWORD
INTERVAL=${BACKUP_INTERVAL_HOURS:-24}
KEEP=${BACKUP_KEEP_DAYS:-14}
for value in "$INTERVAL" "$KEEP"; do
  case $value in
    '' | 0* | *[!0-9]*) echo "backup settings must be whole numbers above 0" >&2; exit 2 ;;
  esac
done

backup() {
  file="sha-$(date -u +%Y%m%dT%H%M%SZ).dump"
  # Leftovers of an interrupted run
  find /backups -maxdepth 1 -type f -name 'sha-*.partial' -delete
  # An unfinished file never gets the final name, and a file that cannot be read is no backup.
  # Reading it to the end matters: --list would only look at the table of contents.
  pg_dump --format=custom --compress=6 --file="/backups/$file.partial" &&
    pg_restore --file=/dev/null "/backups/$file.partial" &&
    sum=$(sha256sum "/backups/$file.partial") &&
    echo "${sum%% *}  $file" >"/backups/$file.sha256" &&
    mv "/backups/$file.partial" "/backups/$file" || return 1
  touch /backups/.last-success
  echo "backup written: $file ($(wc -c <"/backups/$file") bytes)"
  # Old files go only after a new backup succeeded, so a broken job never deletes the last ones.
  find /backups -maxdepth 1 -type f -name 'sha-*.dump*' -mtime "+$KEEP" -delete
}

recent() { [ -n "$(find /backups/.last-success -mmin "-$1" 2>/dev/null)" ]; }

case ${1:-} in
  once) backup ;;
  list) ls -l /backups ;;
  check) recent $((INTERVAL * 60 + 60)) ;;
  loop)
    trap 'exit 0' TERM INT
    while :; do
      pause=60
      # after a restart, wait for the rest of the interval instead of making another one
      if ! recent $((INTERVAL * 60)) && ! backup; then
        echo "backup FAILED, trying again in 5 minutes" >&2
        pause=300
      fi
      sleep "$pause" &
      wait $!
    done
    ;;
  *) echo "usage: backup.sh once|loop|check|list" >&2; exit 2 ;;
esac
