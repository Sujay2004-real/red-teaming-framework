param([switch]$Build)
$ErrorActionPreference = 'Stop'
$taskRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$dockerCommand = Get-Command docker.exe -ErrorAction SilentlyContinue
if (-not $dockerCommand) {
    $taskDocker = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin\docker.exe'
    if (-not (Test-Path -LiteralPath $taskDocker)) { throw 'Docker Desktop is required.' }
} else { $taskDocker = $dockerCommand.Source }
$taskCompose = Join-Path $PSScriptRoot 'toolkit.compose.yml'
try {
    $taskEngine = & $taskDocker info --format '{{.ServerVersion}}' 2>$null
    $taskEngineReady = $LASTEXITCODE -eq 0
} catch { $taskEngineReady = $false }
if (-not $taskEngineReady) {
    Write-Output 'Starting the installed Docker Desktop engine...'
    & $taskDocker desktop start
    if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop could not start. Open it and check its engine status.' }
    $taskEngineDeadline = [DateTime]::UtcNow.AddSeconds(120)
    do {
        try {
            $taskEngine = & $taskDocker info --format '{{.ServerVersion}}' 2>$null
            $taskEngineReady = $LASTEXITCODE -eq 0
        } catch { $taskEngineReady = $false }
        if ($taskEngineReady) { break }
        Start-Sleep -Seconds 2
    } while ([DateTime]::UtcNow -lt $taskEngineDeadline)
    if (-not $taskEngineReady) { throw 'Docker engine is not ready. Check Docker Desktop before retrying.' }
}
Write-Output "Docker engine: $taskEngine"
$taskState = Join-Path $taskRoot 'tmp\omniroute_case_study'
New-Item -ItemType Directory -Path $taskState -Force | Out-Null
$taskKeyPath = Join-Path $taskState 'toolkit-api-key.txt'
if (-not (Test-Path -LiteralPath $taskKeyPath)) {
    $taskBytes = New-Object byte[] 32
    $taskRandom = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $taskRandom.GetBytes($taskBytes) } finally { $taskRandom.Dispose() }
    $taskNewKey = [Convert]::ToBase64String($taskBytes)
    [System.IO.File]::WriteAllText($taskKeyPath, $taskNewKey)
    $taskUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $taskAcl = New-Object System.Security.AccessControl.FileSecurity
    $taskAcl.SetAccessRuleProtection($true, $false)
    $taskAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($taskUser,'FullControl','Allow')))
    Set-Acl -LiteralPath $taskKeyPath -AclObject $taskAcl
}
$env:REDTEAM_TOOLKIT_API_KEY = [System.IO.File]::ReadAllText($taskKeyPath).Trim()
try {
    if ($Build) {
        & $taskDocker buildx build --load --target scanner --tag redteam-scanner:4.0.0 --file (Join-Path $taskRoot 'backend\Dockerfile') (Join-Path $taskRoot 'backend')
        if ($LASTEXITCODE -ne 0) { throw 'Scanner image build failed.' }
    }
    try {
        & $taskDocker image inspect redteam-scanner:4.0.0 --format '{{.Id}}' 2>$null | Out-Null
        $taskImageReady = $LASTEXITCODE -eq 0
    } catch { $taskImageReady = $false }
    if (-not $taskImageReady) {
        throw 'Scanner image is not installed. Run this launcher once with -Build.'
    }
    & $taskDocker compose --file $taskCompose up --build --detach
    if ($LASTEXITCODE -ne 0) { throw 'Toolkit startup failed.' }
    $taskReady = $false
    $taskDeadline = [DateTime]::UtcNow.AddSeconds(120)
    do {
        try {
            $taskResponse = Invoke-RestMethod -Uri 'http://127.0.0.1:18000/ready' -TimeoutSec 4
            $taskReady = $taskResponse.status -eq 'ready'
        } catch { $taskReady = $false }
        if (-not $taskReady) { Start-Sleep -Seconds 2 }
    } while (-not $taskReady -and [DateTime]::UtcNow -lt $taskDeadline)
    if (-not $taskReady) { throw 'Toolkit API did not become ready. Inspect its backend Compose logs.' }
    Write-Output "Toolkit schema: $($taskResponse.schema)"
    $taskInventorySource = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'collect_inventory.py'))
    $taskInventoryLines = $taskInventorySource | & $taskDocker compose --file $taskCompose exec -T backend python -
    if ($LASTEXITCODE -ne 0) { throw 'At least one scanner binary is missing; inspect the tool inventory output.' }
    $taskInventoryPath = Join-Path $taskState 'scanner-inventory.json'
    [System.IO.File]::WriteAllText($taskInventoryPath, ($taskInventoryLines -join [Environment]::NewLine))
    $taskInventory = ($taskInventoryLines -join [Environment]::NewLine) | ConvertFrom-Json
    $taskSmokeFailures = @($taskInventory.smoke_checks.PSObject.Properties | Where-Object {
        $_.Value.error -or $_.Value.passed -ne $true
    })
    if ($taskSmokeFailures.Count -gt 0) { throw "Scanner smoke checks failed: $($taskSmokeFailures.Name -join ', ')" }
    Write-Output 'Framework: http://localhost:15173'
    Write-Output 'API readiness: http://localhost:18000/ready'
    Write-Output "Operator key is stored locally at: $taskKeyPath"
    Write-Output "Verified tool inventory: $taskInventoryPath"
    Write-Output 'In this framework workspace, select Local execution to run tools inside its scanner container.'
    Write-Output 'Register the reviewed target as http://host.docker.internal:20128 when it is reachable from Docker.'
} finally { Remove-Item Env:\REDTEAM_TOOLKIT_API_KEY -ErrorAction SilentlyContinue }
