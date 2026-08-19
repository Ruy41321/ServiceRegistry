<#
.SYNOPSIS
    Runs the Go test suite, the formatting gate and go vet inside a container.

.DESCRIPTION
    Go is not installed on the host: every command runs in a golang:1.26
    container with the module and build caches kept in named volumes, so the
    second run is fast. The Debian-based image is used rather than Alpine
    because the race detector needs cgo and a C toolchain.

.PARAMETER Filter
    Only run tests whose name matches this regular expression (go test -run).

.PARAMETER Package
    Only test this package pattern, for example ./internal/store/...
    Defaults to ./...

.PARAMETER Format
    Rewrite files with gofmt instead of only reporting them.

.PARAMETER NoRace
    Skip the race detector. Faster, but do not use it as the final check.

.PARAMETER Detailed
    Pass -v to go test.

.EXAMPLE
    ./scripts/test.ps1

.EXAMPLE
    ./scripts/test.ps1 -Filter Signature -Detailed

.EXAMPLE
    ./scripts/test.ps1 -Format
#>
[CmdletBinding()]
param(
    [string] $Filter,
    [string] $Package = './...',
    [switch] $Format,
    [switch] $NoRace,
    [switch] $Detailed
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$image = 'golang:1.26'

docker version --format '{{.Server.Version}}' | Out-Null
if (-not $?) {
    throw 'Docker does not answer. Start Docker Desktop and try again.'
}

function Invoke-InContainer {
    param([string] $Script)

    $arguments = @(
        'run', '--rm',
        '-v', "${repoRoot}:/src",
        '-v', 'servicereg-gomod:/go/pkg/mod',
        '-v', 'servicereg-gobuild:/root/.cache/go-build',
        '-w', '/src',
        $image,
        'sh', '-c', $Script
    )
    # No return value: a function that also writes output would fold docker's
    # stdout into it. Callers read $LASTEXITCODE, which is global.
    & docker @arguments
}

if ($Format) {
    Write-Host 'Formatting...' -ForegroundColor Cyan
    Invoke-InContainer 'gofmt -w .'
    if ($LASTEXITCODE -ne 0) { throw "gofmt failed with exit code $LASTEXITCODE." }
    Write-Host 'Done.' -ForegroundColor Green
    return
}

Write-Host 'Checking formatting...' -ForegroundColor Cyan
$unformatted = & docker run --rm -v "${repoRoot}:/src" -w /src $image gofmt -l .
if ($LASTEXITCODE -ne 0) { throw "gofmt failed with exit code $LASTEXITCODE." }
if ($unformatted) {
    Write-Host 'These files are not gofmt-clean:' -ForegroundColor Red
    $unformatted | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    throw 'Run ./scripts/test.ps1 -Format to fix them.'
}

Write-Host 'Vetting...' -ForegroundColor Cyan
Invoke-InContainer 'go vet ./...'
if ($LASTEXITCODE -ne 0) { throw "go vet failed with exit code $LASTEXITCODE." }

$goTest = 'go test'
if (-not $NoRace) { $goTest += ' -race' }
if ($Detailed)    { $goTest += ' -v' }
if ($Filter)      { $goTest += " -run '$Filter'" }
$goTest += " $Package"

Write-Host "Testing ($goTest)..." -ForegroundColor Cyan
Invoke-InContainer $goTest
if ($LASTEXITCODE -ne 0) { throw "Tests failed with exit code $LASTEXITCODE." }

Write-Host 'All checks passed.' -ForegroundColor Green
