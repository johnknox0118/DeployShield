$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
docker compose -f docker-compose.prod.yml up -d --build
Write-Host "DeployShield production Compose stack started."
