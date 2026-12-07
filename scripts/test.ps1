$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Get-Content ".env" | ForEach-Object {
  if ($_ -match '^POSTGRES_PASSWORD=(.+)$') { $env:TEST_DB_PASSWORD = $matches[1].Trim() }
}

.\backend\mvnw.cmd -f scanner-runner\pom.xml test
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

.\backend\mvnw.cmd -f backend\pom.xml test "-Dtest=!LiveIntelligenceProviderTest"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

node .\integrations\ci-client\test-client.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

npm.cmd run typecheck
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

npm.cmd test -- --run
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "ALL DEPLOYSHIELD TEST SUITES PASSED."
