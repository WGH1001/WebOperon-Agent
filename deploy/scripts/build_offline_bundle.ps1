# -*- coding: utf-8 -*-
param(
    [string]$OutDir = "",
    [switch]$Archive
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$VersionFile = Join-Path $RepoRoot "backend\version.py"
$VersionText = [System.IO.File]::ReadAllText($VersionFile, [System.Text.Encoding]::UTF8)
$VersionMatch = [regex]::Match($VersionText, '(?m)^\s*APP_VERSION\s*=\s*["'']([^"'']+)["'']')
if (-not $VersionMatch.Success) {
    throw "Failed to parse APP_VERSION from backend/version.py"
}
$AppVersion = $VersionMatch.Groups[1].Value

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist\weboperon-deploy-$AppVersion"
}

Write-Host "Building offline bundle for WebOperon APP_VERSION=$AppVersion -> $OutDir"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "deploy\nginx") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "config") | Out-Null

$ConfigFiles = @(
    "domain_allowlist.yaml",
    "models.yaml",
    "safety_policy.yaml",
    "tier_budgets.yaml"
)

Push-Location $RepoRoot
try {
    $env:DOCKER_DEFAULT_PLATFORM = "linux/amd64"
    # Docker Compose v2/v5 的 build 子命令不支持 --platform；跨架构强制由 DOCKER_DEFAULT_PLATFORM 承担
    docker compose -f docker-compose.prod.yml build
    if ($LASTEXITCODE -ne 0) { throw "docker compose build failed" }

    docker pull --platform linux/amd64 postgres:16.8-alpine
    if ($LASTEXITCODE -ne 0) { throw "docker pull postgres:16.8-alpine failed" }
    docker pull --platform linux/amd64 redis:7.4.3-alpine
    if ($LASTEXITCODE -ne 0) { throw "docker pull redis:7.4.3-alpine failed" }

    docker save -o (Join-Path $OutDir "weboperon-app.tar") "weboperon-app:$AppVersion"
    if ($LASTEXITCODE -ne 0) { throw "docker save weboperon-app.tar failed" }

    docker save -o (Join-Path $OutDir "weboperon-browser-farm.tar") "weboperon-browser-farm:$AppVersion"
    if ($LASTEXITCODE -ne 0) { throw "docker save weboperon-browser-farm.tar failed" }

    docker save -o (Join-Path $OutDir "weboperon-infra.tar") "weboperon-nginx:$AppVersion" postgres:16.8-alpine redis:7.4.3-alpine
    if ($LASTEXITCODE -ne 0) { throw "docker save weboperon-infra.tar failed" }

    Copy-Item "docker-compose.prod.yml" (Join-Path $OutDir "docker-compose.prod.yml") -Force
    Copy-Item "deploy\nginx\nginx.conf" (Join-Path $OutDir "deploy\nginx\nginx.conf") -Force
    Copy-Item "deploy\.env.docker.example" (Join-Path $OutDir "deploy\.env.docker.example") -Force
    Copy-Item "install.sh" (Join-Path $OutDir "install.sh") -Force
    Copy-Item "deploy\ctl.sh" (Join-Path $OutDir "ctl.sh") -Force
    foreach ($Cfg in $ConfigFiles) {
        Copy-Item (Join-Path "config" $Cfg) (Join-Path $OutDir "config\$Cfg") -Force
    }

    Push-Location $OutDir
    try {
        $Targets = @(
            "weboperon-app.tar",
            "weboperon-browser-farm.tar",
            "weboperon-infra.tar",
            "docker-compose.prod.yml",
            "deploy/nginx/nginx.conf",
            "deploy/.env.docker.example",
            "install.sh",
            "ctl.sh",
            "config/domain_allowlist.yaml",
            "config/models.yaml",
            "config/safety_policy.yaml",
            "config/tier_budgets.yaml"
        )
        $Lines = foreach ($Rel in $Targets) {
            $Hash = (Get-FileHash -Algorithm SHA256 -Path $Rel).Hash.ToLowerInvariant()
            "$Hash  $Rel"
        }
        [System.IO.File]::WriteAllText((Join-Path $OutDir "SHA256SUMS"), ($Lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))
    } finally {
        Pop-Location
    }
} finally {
    Pop-Location
}

Write-Host "Offline bundle created at: $OutDir"

if ($Archive) {
    $ResolvedOut = (Resolve-Path $OutDir).Path
    $ArchiveParent = Split-Path -Parent $ResolvedOut
    $ArchiveBase = Split-Path -Leaf $ResolvedOut
    $ArchiveName = "weboperon-deploy-$AppVersion"
    $ArchivePath = Join-Path $ArchiveParent "$ArchiveName.tar.gz"
    if ($ArchiveBase -eq $ArchiveName) {
        tar -czf $ArchivePath -C $ArchiveParent $ArchiveName
        if ($LASTEXITCODE -ne 0) { throw "tar archive creation failed" }
    } else {
        $StageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("weboperon-stage-" + [System.Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
        try {
            Copy-Item -Recurse -Force $ResolvedOut (Join-Path $StageDir $ArchiveName)
            tar -czf $ArchivePath -C $StageDir $ArchiveName
            if ($LASTEXITCODE -ne 0) { throw "tar archive creation failed" }
        } finally {
            Remove-Item -Recurse -Force $StageDir -ErrorAction SilentlyContinue
        }
    }
    Write-Host "Offline archive created at: $ArchivePath"
}
