<#
.SYNOPSIS
    Starts the Service Registry locally with docker compose.

.DESCRIPTION
    On the first run it creates .env from .env.example and fills in the three
    secrets: an Ed25519 signing key, a JWT secret and an Argon2id hash of a
    freshly generated admin password. That password is printed once and never
    stored anywhere, so write it down.

    Then it brings the stack up and waits for the health endpoint to answer.

.PARAMETER Rebuild
    Rebuild the image even when nothing changed.

.PARAMETER Down
    Stop the stack instead of starting it.

.PARAMETER Volumes
    With -Down, also delete the data volume. This destroys every registered
    service record.

.PARAMETER Logs
    Follow the container logs after the stack is healthy.

.PARAMETER TimeoutSeconds
    How long to wait for the health endpoint. Defaults to 60.

.EXAMPLE
    ./scripts/dev.ps1

.EXAMPLE
    ./scripts/dev.ps1 -Rebuild -Logs

.EXAMPLE
    ./scripts/dev.ps1 -Down -Volumes
#>
[CmdletBinding()]
param(
    [switch] $Rebuild,
    [switch] $Down,
    [switch] $Volumes,
    [switch] $Logs,
    [int] $TimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'

function Get-EnvValue {
    param([string] $Path, [string] $Name, [string] $Default)

    if (-not (Test-Path $Path)) { return $Default }
    foreach ($line in Get-Content $Path) {
        if ($line -match "^\s*$Name\s*=\s*(.+)$") {
            return $Matches[1].Trim().Trim("'").Trim('"')
        }
    }
    return $Default
}

function New-RandomSecret {
    param([int] $Bytes = 36)

    # RandomNumberGenerator::Fill does not exist in Windows PowerShell 5.1.
    $buffer = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($buffer)
}

function New-EnvFile {
    param([string] $EnvPath, [string] $ExamplePath)

    Write-Host 'No .env found: generating one with fresh secrets...' -ForegroundColor Cyan

    # docker compose refuses to parse the file without .env, so the template is
    # copied into place first; keygen and hashpw do not read the configuration,
    # so the still-empty secrets do not bother them.
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    $template = Get-Content $ExamplePath -Raw
    [System.IO.File]::WriteAllText($EnvPath, $template, $utf8NoBom)

    docker compose build registry
    if ($LASTEXITCODE -ne 0) { throw "docker compose build failed with exit code $LASTEXITCODE." }

    $keygen = docker compose run --rm --no-deps -T registry keygen
    if ($LASTEXITCODE -ne 0) { throw "servicereg keygen failed with exit code $LASTEXITCODE." }
    $signingKey = ($keygen | Select-String -Pattern '^REGISTRY_SIGNING_KEY=(.+)$').Matches[0].Groups[1].Value

    $password = New-RandomSecret -Bytes 18
    $hashOutput = $password | docker compose run --rm --no-deps -T registry hashpw
    if ($LASTEXITCODE -ne 0) { throw "servicereg hashpw failed with exit code $LASTEXITCODE." }
    $passwordHash = ($hashOutput | Select-String -Pattern "^ADMIN_PASSWORD_HASH='(.+)'$").Matches[0].Groups[1].Value

    # Line-by-line substitution rather than -replace: the Argon2id hash is full
    # of $ characters, which the replacement side of -replace would read as
    # capture-group references.
    $jwtSecret = New-RandomSecret -Bytes 36
    $lines = foreach ($line in ($template -split "`r?`n")) {
        switch -Regex ($line) {
            '^REGISTRY_SIGNING_KEY=$' { "REGISTRY_SIGNING_KEY=$signingKey" }
            '^ADMIN_PASSWORD_HASH=$'  { "ADMIN_PASSWORD_HASH='$passwordHash'" }
            '^JWT_SECRET=$'           { "JWT_SECRET=$jwtSecret" }
            default                   { $line }
        }
    }
    [System.IO.File]::WriteAllText($EnvPath, ($lines -join "`n"), $utf8NoBom)

    Write-Host ''
    Write-Host '  Admin username: admin' -ForegroundColor Yellow
    Write-Host "  Admin password: $password" -ForegroundColor Yellow
    Write-Host '  This password is shown once and stored nowhere. Write it down now.' -ForegroundColor Yellow
    Write-Host ''
}

function Wait-ForHealth {
    param([string] $Port, [int] $TimeoutSeconds)

    Write-Host "Waiting for http://localhost:$Port/healthz ..." -ForegroundColor Cyan
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)

    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -Uri "http://localhost:$Port/healthz" -UseBasicParsing -TimeoutSec 3
            if ($response.StatusCode -eq 200) { return }
        }
        catch {
            Start-Sleep -Milliseconds 700
        }
    }

    docker compose logs --tail 40
    throw "The service did not become healthy within $TimeoutSeconds seconds."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot '.env'
$envExamplePath = Join-Path $repoRoot '.env.example'

Push-Location $repoRoot
try {
    docker version --format '{{.Server.Version}}' | Out-Null
    if (-not $?) {
        throw 'Docker does not answer. Start Docker Desktop and try again.'
    }

    if ($Down) {
        if ($Volumes) {
            Write-Host 'Stopping the stack and deleting the data volume...' -ForegroundColor Yellow
            docker compose down --volumes
        }
        else {
            Write-Host 'Stopping the stack...' -ForegroundColor Cyan
            docker compose down
        }
        if ($LASTEXITCODE -ne 0) { throw "docker compose down failed with exit code $LASTEXITCODE." }
        return
    }

    if (-not (Test-Path $envPath)) {
        New-EnvFile -EnvPath $envPath -ExamplePath $envExamplePath
    }

    Write-Host 'Starting the stack...' -ForegroundColor Cyan
    if ($Rebuild) {
        docker compose up -d --build --force-recreate
    }
    else {
        docker compose up -d --build
    }
    if ($LASTEXITCODE -ne 0) { throw "docker compose up failed with exit code $LASTEXITCODE." }

    $publicPort = Get-EnvValue -Path $envPath -Name 'HOST_PUBLIC_PORT' -Default '8080'
    $adminPort = Get-EnvValue -Path $envPath -Name 'HOST_ADMIN_PORT' -Default '9090'

    Wait-ForHealth -Port $publicPort -TimeoutSeconds $TimeoutSeconds

    Write-Host ''
    Write-Host 'Service Registry is up.' -ForegroundColor Green
    Write-Host "  Public API   http://localhost:$publicPort/v1/services"
    Write-Host "  Admin panel  http://localhost:$adminPort"
    Write-Host ''
    Write-Host 'On a remote host, reach the panel through a tunnel:' -ForegroundColor Cyan
    Write-Host "  ssh -L ${adminPort}:127.0.0.1:${adminPort} user@your-host"

    if ($Logs) {
        Write-Host ''
        docker compose logs -f
    }
}
finally {
    Pop-Location
}
