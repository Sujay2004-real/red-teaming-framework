$ErrorActionPreference = 'Stop'
$taskRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$taskDockerCommand = Get-Command docker.exe -ErrorAction SilentlyContinue
if ($taskDockerCommand) { $taskDocker = $taskDockerCommand.Source }
else { $taskDocker = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin\docker.exe' }
$taskCompose = Join-Path $PSScriptRoot 'toolkit.compose.yml'
$taskState = Join-Path $taskRoot 'tmp\omniroute_case_study'
$taskKeyPath = Join-Path $taskState 'toolkit-api-key.txt'
if (-not (Test-Path -LiteralPath $taskKeyPath)) { throw 'Start the toolkit before verification.' }
$env:REDTEAM_TOOLKIT_API_KEY = [System.IO.File]::ReadAllText($taskKeyPath).Trim()
try {
    $taskImageId = & $taskDocker image inspect redteam-scanner:4.0.0 --format '{{.Id}}'
    if ($LASTEXITCODE -ne 0) { throw 'Scanner image is unavailable.' }
    $taskReady = Invoke-RestMethod -Uri 'http://127.0.0.1:18000/ready' -TimeoutSec 5
    $taskFrontend = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:15173/' -Method Head -TimeoutSec 5
    Write-Output 'Running the real ZAP baseline against an owned in-container test page...'
    $taskSmokeSource = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'smoke_zap.py'))
    $taskSmokeLines = $taskSmokeSource | & $taskDocker compose --file $taskCompose exec -T backend python -
    $taskSmokeExit = $LASTEXITCODE
    $taskSmokePath = Join-Path $taskState 'zap-smoke.json'
    [System.IO.File]::WriteAllText($taskSmokePath, ($taskSmokeLines -join [Environment]::NewLine))
    if ($taskSmokeExit -ne 0) { throw "ZAP smoke test failed; inspect $taskSmokePath" }
    $taskSmoke = ($taskSmokeLines -join [Environment]::NewLine) | ConvertFrom-Json
    $taskConnectivitySource = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'check_host_connectivity.py'))
    $taskConnectivityLines = $taskConnectivitySource | & $taskDocker compose --file $taskCompose exec -T backend python -
    if ($LASTEXITCODE -ne 0) { throw 'Worker connectivity check could not run.' }
    $taskConnectivityPath = Join-Path $taskState 'host-connectivity.json'
    [System.IO.File]::WriteAllText($taskConnectivityPath, ($taskConnectivityLines -join [Environment]::NewLine))
    $taskConnectivity = ($taskConnectivityLines -join [Environment]::NewLine) | ConvertFrom-Json
    $taskVerification = [ordered]@{
        collected_at = [DateTime]::UtcNow.ToString('o')
        scanner_image_id = $taskImageId
        api_readiness = $taskReady
        frontend_status = [int]$taskFrontend.StatusCode
        zap_smoke_return_code = $taskSmoke.return_code
        zap_summary_present = $taskSmoke.summary_present
        host_target_reachable = $taskConnectivity.reachable
        target_check_method = 'HEAD; no redirect following'
    }
    $taskVerificationPath = Join-Path $taskState 'toolkit-verification.json'
    [System.IO.File]::WriteAllText($taskVerificationPath, ($taskVerification | ConvertTo-Json -Depth 5))
    Write-Output ($taskVerification | ConvertTo-Json -Depth 5)
    Write-Output "ZAP smoke evidence: $taskSmokePath"
    Write-Output "Host connectivity evidence: $taskConnectivityPath"
} finally { Remove-Item Env:\REDTEAM_TOOLKIT_API_KEY -ErrorAction SilentlyContinue }
