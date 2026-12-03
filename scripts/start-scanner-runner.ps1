$ErrorActionPreference = "Stop"
$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
$env:JAVA_HOME = [System.Environment]::GetEnvironmentVariable("JAVA_HOME", "Machine")
if (-not $env:JAVA_HOME) { $env:JAVA_HOME = [System.Environment]::GetEnvironmentVariable("JAVA_HOME", "User") }

$rootDir = Resolve-Path (Join-Path $PSScriptRoot "..")
$jarPath = Join-Path $rootDir "scanner-runner\target\deployshield-scanner-runner.jar"
if (-not (Test-Path $jarPath)) {
    Write-Host "Building standalone deployshield-scanner-runner.jar..."
    & (Join-Path $rootDir "backend\mvnw.cmd") -f (Join-Path $rootDir "scanner-runner\pom.xml") -q package -DskipTests
}

if (-not $env:DEPLOYSHIELD_RUNNER_TOKEN) {
    throw "Set DEPLOYSHIELD_RUNNER_TOKEN (>= 16 chars) before starting the isolated scanner-runner."
}
if (-not $env:DEPLOYSHIELD_STORAGE_ROOT) {
    $env:DEPLOYSHIELD_STORAGE_ROOT = Join-Path $rootDir "storage"
}
if (-not $env:DEPLOYSHIELD_TRIVY_CACHE_DIR) {
    $env:DEPLOYSHIELD_TRIVY_CACHE_DIR = Join-Path $rootDir "storage\scanner-cache\trivy"
}

java -jar $jarPath
