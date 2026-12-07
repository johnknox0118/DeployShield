param(
    [string]$BackupDir = ".\backups\manual-$(Get-Date -Format 'yyyyMMdd-HHmmss')",
    [string]$ContainerName = "",
    [string]$Database = "deployshield"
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

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$absBackup = (Resolve-Path $BackupDir).Path

$pgPass = (Get-Content ".env" | Where-Object { $_ -match '^POSTGRES_PASSWORD=' }) -replace '^POSTGRES_PASSWORD=', ''
if (-not $pgPass) { throw "POSTGRES_PASSWORD missing in .env" }
$pgPass = $pgPass.Trim()

Write-Host "[1/3] Dumping PostgreSQL database '$Database' from '$ContainerName'..."
docker exec -e PGPASSWORD=$pgPass $ContainerName pg_dump -U deployshield -d $Database -Fc -f /tmp/deployshield.dump
if ($LASTEXITCODE -ne 0) { throw "pg_dump failed with exit code $LASTEXITCODE" }
docker cp "${ContainerName}:/tmp/deployshield.dump" (Join-Path $absBackup "deployshield.dump")
if ($LASTEXITCODE -ne 0) { throw "docker cp dump failed with exit code $LASTEXITCODE" }
docker exec $ContainerName rm -f /tmp/deployshield.dump

Write-Host "[2/3] Archiving storage directory..."
if ((Test-Path ".\storage") -and (Get-ChildItem ".\storage" -Force | Measure-Object).Count -gt 0) {
    Compress-Archive -Path ".\storage\*" -DestinationPath (Join-Path $absBackup "storage.zip") -Force
}

Write-Host "[3/3] Writing SHA-256 backup manifest..."
Get-ChildItem $absBackup -File | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    "$hash  $($_.Name)"
} | Set-Content (Join-Path $absBackup "SHA256SUMS.txt") -Encoding UTF8

Write-Host "Backup completed cleanly at: $absBackup"
