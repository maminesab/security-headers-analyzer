# Full verification: lint, tests (including architecture guardrails), and a test-tampering report.
# Usage (from the project root, virtual environment active):  ./scripts/check.ps1
$ErrorActionPreference = "Continue"
$failed = $false

Write-Host "`n=== 1/3 ruff and mypy ===" -ForegroundColor Cyan
python -m ruff check .
if ($LASTEXITCODE -ne 0) { $failed = $true }
python -m ruff format --check .
if ($LASTEXITCODE -ne 0) { $failed = $true }
python -m mypy
if ($LASTEXITCODE -ne 0) { $failed = $true }

Write-Host "`n=== 2/3 pytest (includes architecture guardrails) ===" -ForegroundColor Cyan
$container = $null
if (-not $env:SHA_TEST_DATABASE_URL -and (Get-Command docker -ErrorAction SilentlyContinue)) {
    # a throwaway PostgreSQL in memory, on a free port of this computer only
    $container = docker run -d --rm --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=test `
        -p 127.0.0.1::5432 postgres:17-alpine -c fsync=off
    if ($LASTEXITCODE -eq 0) {
        $address = docker port $container 5432/tcp
        $env:SHA_TEST_DATABASE_URL = "postgresql://postgres:test@$address/postgres"
        foreach ($try in 1..60) {
            docker exec $container pg_isready -q -h 127.0.0.1 -U postgres
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 1
        }
    } else { $container = $null }
}
if (-not $env:SHA_TEST_DATABASE_URL) {
    Write-Host "WARNING: no PostgreSQL and no Docker: the registry and web tests are SKIPPED" -ForegroundColor Yellow
}
python -m pytest
if ($LASTEXITCODE -ne 0) { $failed = $true }
if ($container) {
    docker stop $container | Out-Null
    Remove-Item Env:SHA_TEST_DATABASE_URL
}

Write-Host "`n=== 3/3 removed or changed test lines vs main ===" -ForegroundColor Cyan
$base = git rev-parse --verify main 2>$null
if ($LASTEXITCODE -eq 0 -and $base) {
    $removed = git diff -U0 main -- tests | Select-String -Pattern '^-\s*(assert |def test_|with pytest\.raises)' |
        Where-Object { $_.Line -notmatch '^---' }
    if ($removed) {
        Write-Host "WARNING: these test lines were removed or modified. Review each one:" -ForegroundColor Yellow
        $removed | ForEach-Object { Write-Host "  $($_.Line)" }
    } else {
        Write-Host "No existing assertions or tests were removed." -ForegroundColor Green
    }
} else {
    Write-Host "(no 'main' branch found; skipping. Run: git branch -M main after your first commit)"
}

if ($failed) { Write-Host "`nCHECK FAILED" -ForegroundColor Red; exit 1 }
Write-Host "`nALL CHECKS PASSED" -ForegroundColor Green
