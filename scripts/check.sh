#!/usr/bin/env bash
# Same checks as check.ps1 for macOS/Linux:  ./scripts/check.sh
set -u
failed=0
echo "=== 1/3 ruff and mypy ==="
python -m ruff check . || failed=1
python -m ruff format --check . || failed=1
python -m mypy || failed=1
echo "=== 2/3 pytest ==="
if [ -z "${SHA_TEST_DATABASE_URL:-}" ] && command -v docker >/dev/null &&
  container=$(docker run -d --rm --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=test \
    -p 127.0.0.1::5432 postgres:17-alpine -c fsync=off); then
  # a throwaway PostgreSQL in memory, on a free port of this computer only
  trap 'docker stop "$container" >/dev/null' EXIT
  export SHA_TEST_DATABASE_URL="postgresql://postgres:test@$(docker port "$container" 5432/tcp)/postgres"
  for _ in $(seq 60); do
    docker exec "$container" pg_isready -q -h 127.0.0.1 -U postgres && break
    sleep 1
  done
fi
[ -n "${SHA_TEST_DATABASE_URL:-}" ] || echo "WARNING: no PostgreSQL and no Docker: the registry and web tests are SKIPPED"
python -m pytest || failed=1
echo "=== 3/3 removed or changed test lines vs main ==="
if git rev-parse --verify main >/dev/null 2>&1; then
  removed=$(git diff -U0 main -- tests | grep -E '^-\s*(assert |def test_|with pytest\.raises)' | grep -v '^---' || true)
  if [ -n "$removed" ]; then echo "WARNING: review these removed/modified test lines:"; echo "$removed"; else echo "No existing assertions or tests were removed."; fi
else
  echo "(no main branch; skipping)"
fi
[ $failed -eq 0 ] && echo "ALL CHECKS PASSED" || { echo "CHECK FAILED"; exit 1; }
