$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
docker compose ps
docker compose -f docker-compose.prod.yml ps
