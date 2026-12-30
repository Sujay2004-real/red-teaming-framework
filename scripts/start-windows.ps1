#Requires -Version 5.1
<#
.SYNOPSIS
    Start the framework with Docker and open it in the browser.

.DESCRIPTION
    Starts Docker Desktop if it is not running, rebuilds only what changed,
    waits until the application answers, and opens http://localhost:5173.
    Double-click "Start Framework.cmd" in the repository root to run it.

.PARAMETER NoBuild
    Start the images from the previous build without checking for changes.

.PARAMETER NoBrowser
    Do not open the browser when the application is ready.
#>
[CmdletBinding()]
param(
    [switch]$NoBuild,
    [switch]$NoBrowser
)

# Docker writes its progress to stderr, which Windows PowerShell can treat as an
# error under 'Stop'. Exit codes are checked explicitly instead.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$ui = 'http://localhost:5173'

function Stop-Startup($message) {
    Write-Host ''
    Write-Host $message -ForegroundColor Red
    exit 1
}

function Test-Engine {
    & $docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
    $LASTEXITCODE -eq 0
}

$found = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($found) {
    $docker = $found.Source
} else {
    $docker = @($env:ProgramFiles, $env:LOCALAPPDATA) | Where-Object { $_ } | ForEach-Object {
        Join-Path $_ 'Docker\Docker\resources\bin\docker.exe'
        Join-Path $_ 'Programs\DockerDesktop\resources\bin\docker.exe'
    } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $docker) { Stop-Startup 'Docker Desktop is not installed. Install it and run this again.' }
}

if (-not (Test-Engine)) {
    Write-Host 'Starting Docker Desktop...'
    & $docker desktop start
    $deadline = (Get-Date).AddMinutes(3)
    while (-not (Test-Engine)) {
        if ((Get-Date) -gt $deadline) {
            Stop-Startup 'Docker Desktop is not ready. Open it, wait until it says it is running, and run this again.'
        }
        Start-Sleep -Seconds 2
    }
}

# Attestations carry a timestamp, so an unchanged build would still get a new
# image ID and Compose would restart the containers on every launch.
$env:BUILDX_NO_DEFAULT_ATTESTATIONS = '1'
$compose = @('compose', '--project-directory', $root, '-f', (Join-Path $root 'docker-compose.yml'))
$timer = [System.Diagnostics.Stopwatch]::StartNew()

if (-not $NoBuild) {
    Write-Host 'Checking for changes. Only a first install or a scanner tool update takes long.'
    & $docker @compose build
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'The build failed (see above). Trying the images from the previous build.'
    }
}

& $docker @compose up --detach --no-build --wait --wait-timeout 180
if ($LASTEXITCODE -ne 0) {
    & $docker @compose logs --tail 40 backend
    Stop-Startup 'The framework did not start. The last backend log lines are above.'
}

$ready = $false
for ($attempt = 0; $attempt -lt 60 -and -not $ready; $attempt++) {
    try {
        Invoke-WebRequest -Uri $ui -UseBasicParsing -TimeoutSec 5 | Out-Null
        $ready = $true
    } catch { Start-Sleep -Seconds 1 }
}
if (-not $ready) {
    & $docker @compose logs --tail 40 frontend
    Stop-Startup "The backend is running but $ui does not answer. The last frontend log lines are above."
}

Write-Host ''
Write-Host ("Ready in {0:N0} seconds: {1}" -f $timer.Elapsed.TotalSeconds, $ui) -ForegroundColor Green
Write-Host 'On a first install, the operator key is printed by: docker compose logs backend'
Write-Host 'Stop the framework (data is kept) with: docker compose down'
if (-not $NoBrowser) { Start-Process $ui }
