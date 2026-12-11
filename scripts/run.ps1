# Run the API server: console QR login, then the automated walkthrough.
#
#   scripts\run.ps1                    scan, then read-only self check + text/image/voice
#   scripts\run.ps1 -Port 9000         a different port
#   scripts\run.ps1 -Media a.jpg       also probe the CDN and send one image
#   scripts\run.ps1 -Contact Somebody  a different first-contact test target
#   scripts\run.ps1 -NoBuild           reuse the existing binary
#   scripts\run.ps1 -NoVerify          only the read-only self check
#   scripts\run.ps1 -TextOnly          scan and send one text, no image/video/voice
#   scripts\run.ps1 -DeviceName MY-PC -DeviceType 'Windows 10'
#                                      what the phone lists this login as
#   scripts\run.ps1 -KeepExisting      do not stop a service already on the port
#
# Running it again replaces an instance on the same port by default (Windows lets
# two bind it, which otherwise leaves two processes and a confused machine).
#
# The QR is printed in the console, written to .wxapi\login-qr.png, and its link
# to .wxapi\login-link.txt. It stays scannable across restarts.

# Windows lets two processes bind the same port (SO_REUSEADDR), so a second run
# silently takes over the port while the first one's polls start failing with
# "task was cancelled". Stopping the old one is what "run it" usually means; pass
# -KeepExisting to run a second instance on another -Port on purpose.
param(
    [int] $Port = 8765,
    [string] $StateDir = 'state',
    [string] $Contact = '张三',
    # What the phone will list this login as. Baked into the first login, so set
    # them before scanning.
    [string] $DeviceName,
    [string] $DeviceType,
    [string] $Media,
    [switch] $NoBuild,
    [switch] $NoVerify,
    # only the text: the media sends stay for a second, calmer pass
    # the walkthrough never picks a video by itself; name one to include it
    [string] $Video = '',
    [switch] $TextOnly,
    [switch] $KeepExisting
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Test-Port {
    try {
        $null = Invoke-WebRequest "http://127.0.0.1:$Port/api/status" -TimeoutSec 3 -UseBasicParsing
        return $true
    } catch {
        return $false
    }
}

if (-not $KeepExisting) {
    $running = Get-Process wxapi -ErrorAction SilentlyContinue
    if ($running) {
        if (Test-Port) {
            Write-Host "port $Port already answers; stopping $($running.Count) wxapi.exe (use -KeepExisting to keep it)"
        } else {
            Write-Host "stopping $($running.Count) idle wxapi.exe so this one can bind $Port"
        }
        $running | Stop-Process -Force
        Start-Sleep -Milliseconds 800
    }
}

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
if ($TextOnly) { $serverArgs += @('--text-only') }
if ($Video) { $serverArgs += @('--video', $Video) }
if ($Media) { $serverArgs += @('--media', $Media) }
if ($DeviceName) { $serverArgs += @('--device-name', $DeviceName) }
if ($DeviceType) { $serverArgs += @('--device-type', $DeviceType) }

Write-Host "wxapi $($serverArgs -join ' ')"
& $exe @serverArgs
