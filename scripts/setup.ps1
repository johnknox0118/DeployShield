$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "[setup] Building scanner-runner shaded JAR..."
.\backend\mvnw.cmd -f scanner-runner\pom.xml clean package -DskipTests
if ($LASTEXITCODE -ne 0) { throw "scanner-runner build failed" }

Write-Host "[setup] Building backend JAR..."
.\backend\mvnw.cmd -f backend\pom.xml clean package -DskipTests
if ($LASTEXITCODE -ne 0) { throw "backend build failed" }

Write-Host "[setup] Installing & building frontend dist..."
npm.cmd ci
npm.cmd run build
if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }

Write-Host "[setup] Ensuring PostgreSQL container is up..."
docker compose up -d --wait
Write-Host "[setup] Complete."
