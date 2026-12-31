# Creates .env and random database passwords. Existing files are never changed.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$folder = Join-Path $root 'secrets'
if (-not (Test-Path $folder)) { New-Item -ItemType Directory $folder | Out-Null }
foreach ($name in 'owner_db_password', 'app_db_password') {
    $file = Join-Path $folder $name
    if ((Test-Path $file) -and (Get-Item $file).Length -gt 0) { "kept    secrets/$name"; continue }
    $bytes = New-Object byte[] 32
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    $random.Dispose()
    $text = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    [IO.File]::WriteAllText($file, $text)  # no line break, no byte order mark
    "created secrets/$name"
}
$settings = Join-Path $root '.env'
if (Test-Path $settings) { 'kept    .env' }
else { Copy-Item (Join-Path $root '.env.example') $settings; 'created .env' }
