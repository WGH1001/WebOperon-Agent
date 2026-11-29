<#
.SYNOPSIS
WebOperon local bare-metal development environment manager and port config checker.

.DESCRIPTION
Pure-ASCII PowerShell 5.1+ helper script for WebOperon-Agent (W12.6):
- check  : Static validation of Vite proxy (8010), dev/prod Docker templates (8080/15433 vs 80),
           no forbidden 8081 port allocations, plus live local port inspection.
- status : Show status of processes started by this script and probe 8010/5173 health endpoints.
- start  : Fail-closed key validation (.env or current process env), check 8010/5173 not busy,
           start FastAPI (127.0.0.1:8010) and Vite dev (127.0.0.1:5173), and wait for /health 200.
- stop   : Stop ONLY the managed PIDs recorded under output/dev_env/pids.json (never touches external repos).

.PARAMETER Action
Action to execute: check | status | start | stop

.PARAMETER EnvFile
Optional custom .env file path for the start action (defaults to <repo>\.env if present).
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("check", "status", "start", "stop")]
    [string]$Action,

    [string]$EnvFile = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$StateDir = Join-Path $RepoRoot "output\dev_env"
$StateFile = Join-Path $StateDir "pids.json"
$BackendOutLog = Join-Path $StateDir "backend.out.log"
$BackendErrLog = Join-Path $StateDir "backend.err.log"
$FrontendOutLog = Join-Path $StateDir "frontend.out.log"
$FrontendErrLog = Join-Path $StateDir "frontend.err.log"

$BackendPort = 8010
$FrontendPort = 5173
$BackendHealthUrl = "http://127.0.0.1:8010/health"
$FrontendHealthUrl = "http://127.0.0.1:5173/health"

function Get-ListeningPortInfo {
    param([int]$Port)

    $procId = $null
    try {
        $conns = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
        if ($conns.Count -gt 0) {
            $procId = [int]$conns[0].OwningProcess
        }
    } catch {
        $procId = $null
    }

    if ($null -eq $procId) {
        $lines = @(netstat -ano -p TCP 2>$null)
        foreach ($line in $lines) {
            if ($line -match "^\s*TCP\s+\S+:(\d+)\s+\S+\s+LISTENING\s+(\d+)\s*$") {
                if ([int]$matches[1] -eq $Port) {
                    $procId = [int]$matches[2]
                    break
                }
            }
        }
    }

    if ($null -eq $procId) {
        return [pscustomobject]@{
            Port        = $Port
            Listening   = $false
            ProcessId   = $null
            ProcessName = ""
        }
    }

    $procName = "unknown"
    try {
        $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($null -ne $p) {
            $procName = $p.ProcessName
        }
    } catch {
        $procName = "unknown"
    }

    return [pscustomobject]@{
        Port        = $Port
        Listening   = $true
        ProcessId   = $procId
        ProcessName = $procName
    }
}

function Show-PortTable {
    $specs = @(
        @{ Port = 8010; Role = "WebOperon local FastAPI backend (dev)" },
        @{ Port = 5173; Role = "WebOperon local Vite frontend (dev)" },
        @{ Port = 8080; Role = "WebOperon Docker Nginx (dev/smoke)" },
        @{ Port = 15433; Role = "WebOperon Docker PG16 (dev/smoke)" },
        @{ Port = 8000; Role = "BidGuard-Agent (keep untouched)" },
        @{ Port = 8082; Role = "Contract-Review-Agent (APP_PORT=8082)" },
        @{ Port = 8081; Role = "FORBIDDEN (VMware NAT reserved)" }
    )

    Write-Host ""
    Write-Host ("{0,-8} {1,-11} {2,-8} {3,-18} {4}" -f "PORT", "STATUS", "PID", "PROCESS", "ALLOCATION")
    Write-Host ("{0,-8} {1,-11} {2,-8} {3,-18} {4}" -f "----", "------", "---", "-------", "----------")
    foreach ($spec in $specs) {
        $info = Get-ListeningPortInfo -Port $spec.Port
        $statusStr = if ($info.Listening) { "LISTENING" } else { "FREE" }
        $pidStr = if ($null -ne $info.ProcessId) { "$($info.ProcessId)" } else { "-" }
        $nameStr = if ($info.ProcessName) { $info.ProcessName } else { "-" }
        Write-Host ("{0,-8} {1,-11} {2,-8} {3,-18} {4}" -f $spec.Port, $statusStr, $pidStr, $nameStr, $spec.Role)
    }
    Write-Host ""
}

function Get-DotEnvMap {
    param([string]$Path)

    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) {
        return $map
    }
    $lines = Get-Content -LiteralPath $Path -Encoding UTF8
    foreach ($raw in $lines) {
        $trimmed = $raw.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) {
            continue
        }
        if ($trimmed.StartsWith("export ")) {
            $trimmed = $trimmed.Substring(7).Trim()
        }
        $eqIdx = $trimmed.IndexOf("=")
        if ($eqIdx -lt 1) {
            continue
        }
        $key = $trimmed.Substring(0, $eqIdx).Trim()
        $val = $trimmed.Substring($eqIdx + 1).Trim()
        if ($val.Length -ge 2) {
            if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
                $val = $val.Substring(1, $val.Length - 2)
            }
        }
        $map[$key] = $val
    }
    return $map
}

function Import-DotEnvIfNeeded {
    param([string]$ExplicitEnvFile)

    $targetPath = ""
    if ($ExplicitEnvFile) {
        if (-not (Test-Path -LiteralPath $ExplicitEnvFile)) {
            throw "Specified EnvFile does not exist: $ExplicitEnvFile"
        }
        $targetPath = (Resolve-Path -LiteralPath $ExplicitEnvFile).Path
    } else {
        $defaultEnv = Join-Path $RepoRoot ".env"
        if (Test-Path -LiteralPath $defaultEnv) {
            $targetPath = $defaultEnv
        }
    }

    if (-not $targetPath) {
        return ""
    }

    $loaded = Get-DotEnvMap -Path $targetPath
    foreach ($k in $loaded.Keys) {
        $cur = [Environment]::GetEnvironmentVariable($k, "Process")
        if ([string]::IsNullOrEmpty($cur) -and -not [string]::IsNullOrEmpty($loaded[$k])) {
            [Environment]::SetEnvironmentVariable($k, $loaded[$k], "Process")
        }
    }
    return $targetPath
}

function Test-HttpHealth {
    param([string]$Url)
    try {
        $resp = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 2 -ErrorAction Stop
        return ($resp.StatusCode -eq 200)
    } catch {
        return $false
    }
}

function Get-VerifiedManagedProcess {
    param(
        [int]$ProcessId,
        [string]$RecordedStartUtc
    )

    if ($ProcessId -le 0) {
        return $null
    }
    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        return $null
    }
    if (-not [string]::IsNullOrWhiteSpace($RecordedStartUtc)) {
        try {
            $recordedDt = [DateTimeOffset]::Parse($RecordedStartUtc).UtcDateTime
            $actualDt = $proc.StartTime.ToUniversalTime()
            $diffSec = [Math]::Abs(($actualDt - $recordedDt).TotalSeconds)
            if ($diffSec -gt 3.0) {
                return $null
            }
        } catch {
            return $null
        }
    }
    return $proc
}

function Stop-ManagedProcessTree {
    param(
        [int]$ProcessId,
        [string]$RecordedStartUtc,
        [string]$Label
    )

    $proc = Get-VerifiedManagedProcess -ProcessId $ProcessId -RecordedStartUtc $RecordedStartUtc
    if ($null -eq $proc) {
        Write-Host "[INFO] $Label PID $ProcessId is not running or PID start time mismatch (skipped)."
        return
    }
    & taskkill /PID $ProcessId /T /F 2>&1 | Out-Null
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline) {
        if ($null -eq (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
            break
        }
        Start-Sleep -Milliseconds 200
    }
    Write-Host "[OK] Stopped $Label process tree (PID=$ProcessId)."
}

function Invoke-CheckAction {
    $errors = New-Object System.Collections.Generic.List[string]

    $viteConfigPath = Join-Path $RepoRoot "frontend\vite.config.ts"
    $composeDevPath = Join-Path $RepoRoot "docker-compose.yml"
    $composeProdPath = Join-Path $RepoRoot "docker-compose.prod.yml"
    $envExamplePath = Join-Path $RepoRoot ".env.example"
    $dockerProdEnvPath = Join-Path $RepoRoot "deploy\.env.docker.example"
    $dockerDevEnvPath = Join-Path $RepoRoot "deploy\.env.docker.dev.example"

    foreach ($reqFile in @($viteConfigPath, $composeDevPath, $composeProdPath, $envExamplePath, $dockerProdEnvPath, $dockerDevEnvPath)) {
        if (-not (Test-Path -LiteralPath $reqFile)) {
            $errors.Add("Missing required file: $reqFile")
        }
    }
    if ($errors.Count -gt 0) {
        foreach ($e in $errors) { Write-Host "[FAIL] $e" }
        return 1
    }

    # 1. Vite default proxy check (8010 only, no 8000 fallback)
    $viteLines = Get-Content -LiteralPath $viteConfigPath -Encoding UTF8
    $viteJoined = ($viteLines -join "`n")
    if ($viteJoined -notmatch "VITE_BACKEND_ORIGIN\s*\|\|\s*['""]http://127\.0\.0\.1:8010['""]") {
        $errors.Add("frontend/vite.config.ts must default VITE_BACKEND_ORIGIN to http://127.0.0.1:8010")
    }
    foreach ($ln in $viteLines) {
        $codeOnly = ($ln -split "//", 2)[0]
        if ($codeOnly -match "(127\.0\.0\.1|localhost):8000") {
            $errors.Add("frontend/vite.config.ts still references port 8000: $ln")
        }
    }

    # 2. Dev Docker compose + deploy/.env.docker.dev.example (8080 + 15433 + :8080 CORS)
    $composeDevText = Get-Content -LiteralPath $composeDevPath -Raw -Encoding UTF8
    if ($composeDevText -notmatch '\$\{NGINX_HTTP_PORT:-8080\}:80') {
        $errors.Add("docker-compose.yml must default NGINX_HTTP_PORT to 8080")
    }
    if ($composeDevText -notmatch '\$\{POSTGRES_PORT:-15433\}:5432') {
        $errors.Add("docker-compose.yml must default POSTGRES_PORT to 15433")
    }
    if ($composeDevText -notmatch 'CORS_ALLOWED_ORIGINS:\s*\$\{CORS_ALLOWED_ORIGINS:-http://127\.0\.0\.1:8080,http://localhost:8080\}') {
        $errors.Add("docker-compose.yml must default CORS_ALLOWED_ORIGINS to :8080")
    }

    $devDockerMap = Get-DotEnvMap -Path $dockerDevEnvPath
    if ($devDockerMap["NGINX_HTTP_PORT"] -ne "8080") {
        $errors.Add("deploy/.env.docker.dev.example NGINX_HTTP_PORT must be 8080")
    }
    if ($devDockerMap["POSTGRES_PORT"] -ne "15433") {
        $errors.Add("deploy/.env.docker.dev.example POSTGRES_PORT must be 15433")
    }
    if ($devDockerMap["CORS_ALLOWED_ORIGINS"] -notmatch "http://127\.0\.0\.1:8080" -or $devDockerMap["CORS_ALLOWED_ORIGINS"] -notmatch "http://localhost:8080") {
        $errors.Add("deploy/.env.docker.dev.example CORS_ALLOWED_ORIGINS must include :8080 origins")
    }
    foreach ($secretKey in @("POSTGRES_PASSWORD", "VAULT_MASTER_KEY", "JWT_SECRET_KEY", "APPROVAL_HMAC_SECRET")) {
        if (-not $devDockerMap.ContainsKey($secretKey) -or -not [string]::IsNullOrEmpty($devDockerMap[$secretKey])) {
            $errors.Add("deploy/.env.docker.dev.example secret placeholder $secretKey must be present and empty")
        }
    }

    # 3. Prod Docker compose + deploy/.env.docker.example (keep 80 intact)
    $composeProdText = Get-Content -LiteralPath $composeProdPath -Raw -Encoding UTF8
    if ($composeProdText -notmatch '\$\{NGINX_HTTP_PORT:-80\}:80') {
        $errors.Add("docker-compose.prod.yml must keep NGINX_HTTP_PORT:-80")
    }
    if ($composeProdText -match 'CORS_ALLOWED_ORIGINS:.*8080') {
        $errors.Add("docker-compose.prod.yml must not default CORS_ALLOWED_ORIGINS to 8080")
    }
    $prodDockerMap = Get-DotEnvMap -Path $dockerProdEnvPath
    if ($prodDockerMap["NGINX_HTTP_PORT"] -ne "80") {
        $errors.Add("deploy/.env.docker.example must keep NGINX_HTTP_PORT=80")
    }
    if ($prodDockerMap["CORS_ALLOWED_ORIGINS"] -ne "http://127.0.0.1,http://localhost") {
        $errors.Add("deploy/.env.docker.example must keep prod CORS_ALLOWED_ORIGINS=http://127.0.0.1,http://localhost")
    }

    # 4. Bare-metal .env.example check
    $envExampleMap = Get-DotEnvMap -Path $envExamplePath
    if ($envExampleMap["CORS_ALLOWED_ORIGINS"] -notmatch "http://127\.0\.0\.1:5173" -or $envExampleMap["CORS_ALLOWED_ORIGINS"] -notmatch "http://localhost:5173") {
        $errors.Add(".env.example must keep 5173 origins in CORS_ALLOWED_ORIGINS")
    }

    # 5. Forbidden port 8081 scan across non-comment lines
    $scanTargets = @($viteConfigPath, $composeDevPath, $composeProdPath, $envExamplePath, $dockerProdEnvPath, $dockerDevEnvPath)
    foreach ($target in $scanTargets) {
        $isTs = $target.EndsWith(".ts")
        $lines = Get-Content -LiteralPath $target -Encoding UTF8
        $lineNo = 0
        foreach ($ln in $lines) {
            $lineNo += 1
            $stripped = if ($isTs) { ($ln -split "//", 2)[0] } else { ($ln -split "#", 2)[0] }
            if ($stripped -match "(?<![0-9])8081(?![0-9])") {
                $errors.Add("Forbidden port 8081 found in active config ${target}:$lineNo -> $stripped")
            }
        }
    }

    Show-PortTable

    if ($errors.Count -gt 0) {
        foreach ($e in $errors) {
            Write-Host "[FAIL] $e"
        }
        return 1
    }

    Write-Host "[OK] All static port checks passed (dev=8010/5173, docker-dev=8080/15433, prod=80, forbidden 8081 unused)."
    return 0
}

function Invoke-StatusAction {
    Write-Host "=== WebOperon Managed Dev Processes ==="
    if (Test-Path -LiteralPath $StateFile) {
        $state = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $beProc = Get-VerifiedManagedProcess -ProcessId ([int]$state.backend_pid) -RecordedStartUtc ([string]$state.backend_start_utc)
        $feProc = Get-VerifiedManagedProcess -ProcessId ([int]$state.frontend_pid) -RecordedStartUtc ([string]$state.frontend_start_utc)
        $beState = if ($null -ne $beProc) { "RUNNING (PID=$($state.backend_pid))" } else { "STOPPED" }
        $feState = if ($null -ne $feProc) { "RUNNING (PID=$($state.frontend_pid))" } else { "STOPPED" }
        Write-Host "Backend  (8010): $beState"
        Write-Host "Frontend (5173): $feState"
        Write-Host "Started UTC    : $($state.started_at_utc)"
    } else {
        Write-Host "Managed state  : None ($StateFile not present)"
    }

    $beOk = Test-HttpHealth -Url $BackendHealthUrl
    $feOk = Test-HttpHealth -Url $FrontendHealthUrl
    Write-Host "Health 8010/health : $(if ($beOk) { 'HTTP 200 OK' } else { 'UNREACHABLE' })"
    Write-Host "Health 5173/health : $(if ($feOk) { 'HTTP 200 OK' } else { 'UNREACHABLE' })"

    Show-PortTable
    return 0
}

function Invoke-StartAction {
    if (Test-Path -LiteralPath $StateFile) {
        $existing = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $beAlive = Get-VerifiedManagedProcess -ProcessId ([int]$existing.backend_pid) -RecordedStartUtc ([string]$existing.backend_start_utc)
        $feAlive = Get-VerifiedManagedProcess -ProcessId ([int]$existing.frontend_pid) -RecordedStartUtc ([string]$existing.frontend_start_utc)
        if ($null -ne $beAlive -or $null -ne $feAlive) {
            Write-Host "[FAIL] Managed dev_env processes are already running. Run -Action stop first."
            return 1
        }
        Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue
    }

    foreach ($portCheck in @($BackendPort, $FrontendPort)) {
        $info = Get-ListeningPortInfo -Port $portCheck
        if ($info.Listening) {
            Write-Host "[FAIL] Port $portCheck is already in use by PID $($info.ProcessId) ($($info.ProcessName)). Refusing to kill unknown process."
            return 1
        }
    }

    $pythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $pythonExe)) {
        Write-Host "[FAIL] Virtualenv Python not found at $pythonExe"
        return 1
    }
    $npmCmd = Get-Command "npm.cmd" -ErrorAction SilentlyContinue
    if ($null -eq $npmCmd) {
        $npmCmd = Get-Command "npm" -ErrorAction SilentlyContinue
    }
    if ($null -eq $npmCmd) {
        Write-Host "[FAIL] npm executable not found in PATH"
        return 1
    }

    $loadedEnv = Import-DotEnvIfNeeded -ExplicitEnvFile $EnvFile
    if ($loadedEnv) {
        Write-Host "[INFO] Loaded environment defaults from $loadedEnv"
    }

    # Fail-closed secret checks (never inject fallback secrets)
    $requiredSecrets = @("VAULT_MASTER_KEY", "JWT_SECRET_KEY", "APPROVAL_HMAC_SECRET")
    $missing = @()
    foreach ($secName in $requiredSecrets) {
        $val = [Environment]::GetEnvironmentVariable($secName, "Process")
        if ([string]::IsNullOrWhiteSpace($val)) {
            $missing += $secName
        }
    }
    if ($missing.Count -gt 0) {
        Write-Host "[FAIL] Missing required security env vars (fail-closed, no default secrets allowed): $($missing -join ', ')"
        return 1
    }

    $prevPyPath = $env:PYTHONPATH
    $env:PYTHONPATH = $RepoRoot
    try {
        $validatePy = "import os, sys; from core.credential_vault import decode_vault_master_key; decode_vault_master_key(os.environ['VAULT_MASTER_KEY']); assert len(os.environ['JWT_SECRET_KEY'].encode('utf-8')) >= 32, 'JWT_SECRET_KEY < 32 bytes'; assert len(os.environ['APPROVAL_HMAC_SECRET'].encode('utf-8')) >= 32, 'APPROVAL_HMAC_SECRET < 32 bytes'"
        & $pythonExe -c $validatePy 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[FAIL] Security secret format/length invalid (VAULT_MASTER_KEY must decode to 32 bytes; JWT_SECRET_KEY & APPROVAL_HMAC_SECRET >= 32 bytes)."
            return 1
        }
    } finally {
        if ($null -eq $prevPyPath) {
            Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
        } else {
            $env:PYTHONPATH = $prevPyPath
        }
    }

    if ([string]::IsNullOrWhiteSpace($env:VITE_BACKEND_ORIGIN)) {
        $env:VITE_BACKEND_ORIGIN = "http://127.0.0.1:8010"
    }

    if (-not (Test-Path -LiteralPath $StateDir)) {
        New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
    }
    foreach ($logFile in @($BackendOutLog, $BackendErrLog, $FrontendOutLog, $FrontendErrLog)) {
        if (Test-Path -LiteralPath $logFile) {
            Remove-Item -LiteralPath $logFile -Force -ErrorAction SilentlyContinue
        }
    }

    $beProc = $null
    $feProc = $null
    $beStartUtc = ""
    $feStartUtc = ""

    try {
        $beProc = Start-Process -FilePath $pythonExe `
            -ArgumentList @("-m", "uvicorn", "backend.app:create_backend_app", "--factory", "--host", "127.0.0.1", "--port", "8010") `
            -WorkingDirectory $RepoRoot `
            -RedirectStandardOutput $BackendOutLog `
            -RedirectStandardError $BackendErrLog `
            -WindowStyle Hidden `
            -PassThru
        $beStartUtc = $beProc.StartTime.ToUniversalTime().ToString("o")

        $feProc = Start-Process -FilePath $npmCmd.Source `
            -ArgumentList @("--prefix", "frontend", "run", "dev") `
            -WorkingDirectory $RepoRoot `
            -RedirectStandardOutput $FrontendOutLog `
            -RedirectStandardError $FrontendErrLog `
            -WindowStyle Hidden `
            -PassThru
        $feStartUtc = $feProc.StartTime.ToUniversalTime().ToString("o")

        $payload = [ordered]@{
            backend_pid        = $beProc.Id
            backend_start_utc  = $beStartUtc
            frontend_pid       = $feProc.Id
            frontend_start_utc = $feStartUtc
            started_at_utc     = (Get-Date).ToUniversalTime().ToString("o")
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($StateFile, (($payload | ConvertTo-Json -Depth 3) -replace "`r`n", "`n"), $utf8NoBom)

        $deadline = (Get-Date).AddSeconds(25)
        $ready = $false
        while ((Get-Date) -lt $deadline) {
            $beProc.Refresh()
            $feProc.Refresh()
            if ($beProc.HasExited -or $feProc.HasExited) {
                break
            }
            if ((Test-HttpHealth -Url $BackendHealthUrl) -and (Test-HttpHealth -Url $FrontendHealthUrl)) {
                $ready = $true
                break
            }
            Start-Sleep -Milliseconds 500
        }

        if (-not $ready) {
            Write-Host "[FAIL] dev_env startup timed out or exited early. Check logs under $StateDir"
            Stop-ManagedProcessTree -ProcessId $feProc.Id -RecordedStartUtc $feStartUtc -Label "frontend"
            Stop-ManagedProcessTree -ProcessId $beProc.Id -RecordedStartUtc $beStartUtc -Label "backend"
            Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue
            return 1
        }
    } catch {
        Write-Host "[FAIL] Failed to launch dev_env processes: $($_.Exception.Message)"
        if ($null -ne $feProc) {
            Stop-ManagedProcessTree -ProcessId $feProc.Id -RecordedStartUtc $feStartUtc -Label "frontend"
        }
        if ($null -ne $beProc) {
            Stop-ManagedProcessTree -ProcessId $beProc.Id -RecordedStartUtc $beStartUtc -Label "backend"
        }
        Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue
        return 1
    }

    Write-Host "[OK] WebOperon local dev started: Backend http://127.0.0.1:8010 (PID=$($beProc.Id)), Frontend http://127.0.0.1:5173 (PID=$($feProc.Id))"
    return 0
}

function Invoke-StopAction {
    if (-not (Test-Path -LiteralPath $StateFile)) {
        Write-Host "[INFO] No managed dev_env state found at $StateFile."
        return 0
    }
    $state = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
    Stop-ManagedProcessTree -ProcessId ([int]$state.frontend_pid) -RecordedStartUtc ([string]$state.frontend_start_utc) -Label "frontend"
    Stop-ManagedProcessTree -ProcessId ([int]$state.backend_pid) -RecordedStartUtc ([string]$state.backend_start_utc) -Label "backend"
    Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue
    Write-Host "[OK] Managed dev_env processes stopped and state cleared."
    return 0
}

$exitCode = 0
switch ($Action) {
    "check"  { $exitCode = Invoke-CheckAction }
    "status" { $exitCode = Invoke-StatusAction }
    "start"  { $exitCode = Invoke-StartAction }
    "stop"   { $exitCode = Invoke-StopAction }
}
exit $exitCode
