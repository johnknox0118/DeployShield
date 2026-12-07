param(
    [Parameter(Mandatory=$true)][string]$BackupDir,
    [string]$TargetDatabase = "deployshield_restore_verify"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$absBackup = (Resolve-Path $BackupDir).Path
$dumpPath = Join-Path $absBackup "deployshield.dump"
if (-not (Test-Path $dumpPath)) { throw "Dump file not found: $dumpPath" }

Write-Host "[1/3] Verifying SHA-256 checksums..."
$sumsFile = Join-Path $absBackup "SHA256SUMS.txt"
if (Test-Path $sumsFile) {
    foreach ($line in (Get-Content $sumsFile)) {
        if ($line -match '^([A-Fa-f0-9]{64})\s+(.+)$') {
            $expected = $matches[1].ToUpper()
            $file = Join-Path $absBackup $matches[2].Trim()
            $actual = (Get-FileHash $file -Algorithm SHA256).Hash.ToUpper()
            if ($expected -ne $actual) { throw "Checksum mismatch for $file" }
        }
    }
}

$pgPass = (Get-Content ".env" | Where-Object { $_ -match '^POSTGRES_PASSWORD=' }) -replace '^POSTGRES_PASSWORD=', ''
if (-not $pgPass) { throw "POSTGRES_PASSWORD missing in .env" }

Write-Host "[2/3] Restoring dump into isolated database '$TargetDatabase'..."
docker exec -e PGPASSWORD=$pgPass deployshield-postgres psql -U deployshield -d postgres -c "DROP DATABASE IF EXISTS `"$TargetDatabase`";"
docker exec -e PGPASSWORD=$pgPass deployshield-postgres psql -U deployshield -d postgres -c "CREATE DATABASE `"$TargetDatabase`";"
docker cp $dumpPath deployshield-postgres:/tmp/restore.dump
docker exec -e PGPASSWORD=$pgPass deployshield-postgres pg_restore -U deployshield -d $TargetDatabase --no-owner /tmp/restore.dump
docker exec deployshield-postgres rm -f /tmp/restore.dump

Write-Host "[3/3] Verifying schema & row count in '$TargetDatabase'..."
docker exec -e PGPASSWORD=$pgPass deployshield-postgres psql -U deployshield -d $TargetDatabase -c "SELECT count(*) AS flyway_migrations FROM flyway_schema_history;"
Write-Host "Isolated restore verification succeeded on database '$TargetDatabase'."
