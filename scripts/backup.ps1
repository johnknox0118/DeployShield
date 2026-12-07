param(
    [string]$BackupDir = ".\backups\manual-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$absBackup = (Resolve-Path $BackupDir).Path

$pgPass = (Get-Content ".env" | Where-Object { $_ -match '^POSTGRES_PASSWORD=' }) -replace '^POSTGRES_PASSWORD=', ''
if (-not $pgPass) { throw "POSTGRES_PASSWORD missing in .env" }

Write-Host "[1/3] Dumping PostgreSQL database..."
docker exec -e PGPASSWORD=$pgPass deployshield-postgres pg_dump -U deployshield -d deployshield -Fc -f /tmp/deployshield.dump
docker cp deployshield-postgres:/tmp/deployshield.dump (Join-Path $absBackup "deployshield.dump")
docker exec deployshield-postgres rm -f /tmp/deployshield.dump

Write-Host "[2/3] Archiving storage directory..."
if (Test-Path ".\storage") {
    Compress-Archive -Path ".\storage\*" -DestinationPath (Join-Path $absBackup "storage.zip") -Force
}

Write-Host "[3/3] Writing SHA-256 backup manifest..."
Get-ChildItem $absBackup -File | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    "$hash  $($_.Name)"
} | Set-Content (Join-Path $absBackup "SHA256SUMS.txt") -Encoding UTF8

Write-Host "Backup completed cleanly at: $absBackup"
