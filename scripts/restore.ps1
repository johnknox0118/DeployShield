param(
    [Parameter(Mandatory=$true)][string]$BackupDir,
    [string]$TargetDatabase = "deployshield_restore_verify",
    [string]$ContainerName = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $ContainerName) {
    $running = @(docker ps --format "{{.Names}}")
    if ($running -contains "deployshield-prod-postgres") {
        $ContainerName = "deployshield-prod-postgres"
    } elseif ($running -contains "deployshield-postgres") {
        $ContainerName = "deployshield-postgres"
    } else {
        throw "No running DeployShield PostgreSQL container found (expected deployshield-postgres or deployshield-prod-postgres)."
    }
}

$absBackup = (Resolve-Path $BackupDir).Path
$dumpPath = Join-Path $absBackup "deployshield.dump"
if (-not (Test-Path $dumpPath)) { throw "Dump file not found: $dumpPath" }

Write-Host "[1/4] Verifying SHA-256 checksums..."
$sumsFile = Join-Path $absBackup "SHA256SUMS.txt"
if (Test-Path $sumsFile) {
    foreach ($line in (Get-Content $sumsFile)) {
        if ($line -match '^([A-Fa-f0-9]{64})\s+(.+)$') {
            $expected = $matches[1].ToUpper()
            $file = Join-Path $absBackup $matches[2].Trim()
            if (-not (Test-Path $file)) { throw "Missing artifact from manifest: $file" }
            $actual = (Get-FileHash $file -Algorithm SHA256).Hash.ToUpper()
            if ($expected -ne $actual) { throw "Checksum mismatch for $file" }
        }
    }
}

$pgPass = (Get-Content ".env" | Where-Object { $_ -match '^POSTGRES_PASSWORD=' }) -replace '^POSTGRES_PASSWORD=', ''
if (-not $pgPass) { throw "POSTGRES_PASSWORD missing in .env" }
$pgPass = $pgPass.Trim()

Write-Host "[2/4] Restoring dump into isolated database '$TargetDatabase' on '$ContainerName'..."
docker exec -e PGPASSWORD=$pgPass $ContainerName psql -U deployshield -d postgres -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$TargetDatabase' AND pid <> pg_backend_pid();" | Out-Null
docker exec -e PGPASSWORD=$pgPass $ContainerName psql -U deployshield -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS `"$TargetDatabase`";"
if ($LASTEXITCODE -ne 0) { throw "DROP DATABASE failed" }
docker exec -e PGPASSWORD=$pgPass $ContainerName psql -U deployshield -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE `"$TargetDatabase`";"
if ($LASTEXITCODE -ne 0) { throw "CREATE DATABASE failed" }

docker cp $dumpPath "${ContainerName}:/tmp/restore.dump"
if ($LASTEXITCODE -ne 0) { throw "docker cp dump into container failed" }
docker exec -e PGPASSWORD=$pgPass $ContainerName pg_restore -U deployshield -d $TargetDatabase --exit-on-error --no-owner --no-privileges /tmp/restore.dump
$restoreExit = $LASTEXITCODE
docker exec $ContainerName rm -f /tmp/restore.dump
if ($restoreExit -ne 0) { throw "pg_restore failed with exit code $restoreExit" }

Write-Host "[3/4] Verifying schema & row integrity in '$TargetDatabase'..."
docker exec -e PGPASSWORD=$pgPass $ContainerName psql -U deployshield -d $TargetDatabase -v ON_ERROR_STOP=1 -c "SELECT count(*) AS flyway_migrations FROM flyway_schema_history;"
if ($LASTEXITCODE -ne 0) { throw "Flyway history verification query failed" }
docker exec -e PGPASSWORD=$pgPass $ContainerName psql -U deployshield -d $TargetDatabase -v ON_ERROR_STOP=1 -c "SELECT (SELECT count(*) FROM information_schema.tables WHERE table_schema='public') AS public_tables, (SELECT count(*) FROM organizations) AS orgs, (SELECT count(*) FROM users) AS users, (SELECT count(*) FROM projects) AS projects, (SELECT count(*) FROM container_artifacts) AS artifacts;"
if ($LASTEXITCODE -ne 0) { throw "Schema/data integrity verification query failed" }

$storageZip = Join-Path $absBackup "storage.zip"
if (Test-Path $storageZip) {
    Write-Host "[4/4] Verifying storage archive extraction..."
    $tmpStorage = Join-Path $env:TEMP ("ds-restore-storage-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $tmpStorage | Out-Null
    try {
        Expand-Archive -Path $storageZip -DestinationPath $tmpStorage -Force
        $extractedCount = (Get-ChildItem $tmpStorage -Recurse -File | Measure-Object).Count
        Write-Host "Storage archive verified cleanly ($extractedCount extracted files)."
    } finally {
        Remove-Item $tmpStorage -Recurse -Force -ErrorAction SilentlyContinue
    }
} else {
    Write-Host "[4/4] No storage.zip present in backup (skipping storage archive test)."
}

Write-Host "Isolated restore verification succeeded on database '$TargetDatabase'."
