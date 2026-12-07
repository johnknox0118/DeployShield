$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
docker compose -f docker-compose.prod.yml down
Write-Host "DeployShield production Compose stack stopped (volumes preserved)."
