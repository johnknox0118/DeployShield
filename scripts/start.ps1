$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path ".env")) {
    throw "Missing .env file. Copy .env.example to .env and configure POSTGRES_PASSWORD, DEPLOYSHIELD_RUNNER_TOKEN, and DEPLOYSHIELD_WEBHOOK_MASTER_KEY."
}
New-Item -ItemType Directory -Force -Path (Join-Path $root "storage") | Out-Null
if (-not $env:DEPLOYSHIELD_HOST_STORAGE_ROOT) {
    $env:DEPLOYSHIELD_HOST_STORAGE_ROOT = Join-Path $root "storage"
}
docker compose -f docker-compose.prod.yml up -d --build --wait
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed with exit code $LASTEXITCODE" }
Write-Host "DeployShield production Compose stack started."
