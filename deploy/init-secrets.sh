#!/bin/sh
# Creates .env and random database passwords. Existing files are never changed.
set -eu
cd "$(dirname "$0")/.."
umask 022
mkdir -p secrets
# Only this folder keeps other users of the host out: the files must be readable for the
# unprivileged users inside the containers.
chmod 700 secrets
for name in owner_db_password app_db_password; do
  if [ -s "secrets/$name" ]; then echo "kept    secrets/$name"; continue; fi
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"secrets/$name"
  chmod 644 "secrets/$name"
  echo "created secrets/$name"
done
if [ -e .env ]; then echo "kept    .env"; else cp .env.example .env; echo "created .env"; fi
