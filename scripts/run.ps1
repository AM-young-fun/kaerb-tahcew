# Run the API server: console QR login, then the automated walkthrough.
#
#   scripts\run.ps1                    scan, then read-only self check + one text
#   scripts\run.ps1 -Port 9000         a different port
#   scripts\run.ps1 -Media a.jpg       also probe the CDN and send one image
#   scripts\run.ps1 -Contact Somebody  a different first-contact test target
#   scripts\run.ps1 -NoBuild           reuse the existing binary
#   scripts\run.ps1 -NoVerify          only the read-only self check
#
# The QR is printed in the console, written to .wxapi\login-qr.png, and its link
# to .wxapi\login-link.txt. It stays scannable across restarts.

param(
    [int] $Port = 8765,
    [string] $StateDir = 'state',
    [string] $Contact = '测试联系人',
    [string] $Media,
    [switch] $NoBuild,
    [switch] $NoVerify
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $NoBuild) {
    & (Join-Path $PSScriptRoot 'build.ps1') release
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$exe = Join-Path $root 'target\release\wxapi.exe'
if (-not (Test-Path $exe)) { throw "missing $exe; run scripts\build.ps1 first" }

$serverArgs = @('--state-dir', $StateDir, '--port', $Port)
if (-not $NoVerify) {
    $serverArgs += @('--verify', '--contact', $Contact)
}
if ($Media) { $serverArgs += @('--media', $Media) }

Write-Host "wxapi $($serverArgs -join ' ')"
& $exe @serverArgs
