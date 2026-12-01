# -*- coding: utf-8 -*-
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$OutDir = if ($args.Count -ge 1 -and $args[0]) { $args[0] } else { Join-Path $RepoRoot "dist\offline-bundle" }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "deploy\nginx") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "deploy\scripts") | Out-Null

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

    docker save -o (Join-Path $OutDir "weboperon-app.tar") weboperon-app:1.0.0
    if ($LASTEXITCODE -ne 0) { throw "docker save weboperon-app.tar failed" }

    docker save -o (Join-Path $OutDir "weboperon-browser-farm.tar") weboperon-browser-farm:1.0.0
    if ($LASTEXITCODE -ne 0) { throw "docker save weboperon-browser-farm.tar failed" }

    docker save -o (Join-Path $OutDir "weboperon-infra.tar") weboperon-nginx:1.0.0 postgres:16.8-alpine redis:7.4.3-alpine
    if ($LASTEXITCODE -ne 0) { throw "docker save weboperon-infra.tar failed" }

    Copy-Item "docker-compose.prod.yml" (Join-Path $OutDir "docker-compose.prod.yml") -Force
    Copy-Item "deploy\nginx\nginx.conf" (Join-Path $OutDir "deploy\nginx\nginx.conf") -Force
    Copy-Item "deploy\.env.docker.example" (Join-Path $OutDir "deploy\.env.docker.example") -Force
    Copy-Item "deploy\scripts\install_offline.sh" (Join-Path $OutDir "deploy\scripts\install_offline.sh") -Force

    Push-Location $OutDir
    try {
        $Targets = @(
            "weboperon-app.tar",
            "weboperon-browser-farm.tar",
            "weboperon-infra.tar",
            "docker-compose.prod.yml",
            "deploy/nginx/nginx.conf",
            "deploy/.env.docker.example",
            "deploy/scripts/install_offline.sh"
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
