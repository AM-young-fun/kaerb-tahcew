# Rehearse the whole walkthrough against the offline mock, with no phone and no
# real challenge. Binds 127.0.0.1:80 and :443 for the mock and serves the API on
# 8767, so it can run while the real server keeps 8765.
#
#   scripts\rehearse.ps1            # build if needed, then rehearse
#   scripts\rehearse.ps1 -NoBuild   # reuse the binaries
#
# Expects this to print, in order: a login link, the scan/approval lines, the
# read-only self check, four accepted sends and the round-trip line.
param([switch]$NoBuild)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$dir = Join-Path $root "rehearsal"
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
New-Item -ItemType Directory -Path $dir | Out-Null

if (-not $NoBuild) {
    & (Join-Path $PSScriptRoot "build.ps1")
}

$mock = Start-Process -FilePath (Join-Path $root "target\release\examples\mock_server.exe") `
    -ArgumentList (Join-Path $dir "server-key.pem") `
    -WorkingDirectory $root -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "mock.out") -RedirectStandardError (Join-Path $dir "mock.err")
Start-Sleep -Seconds 3
if (-not (Test-Path (Join-Path $dir "server-key.pem"))) { throw "the mock did not start" }

# The binary pins the service key; point it at the mock's.
$env:WXPROTO_PIN_OVERRIDE_PEM = Get-Content (Join-Path $dir "server-key.pem") -Raw

$wxapi = Start-Process -FilePath (Join-Path $root "target\release\wxapi.exe") `
    -ArgumentList "--state-dir", (Join-Path $dir "state"), "--port", "8767", `
                  "--long-host", "127.0.0.1", "--short-host", "127.0.0.1", "--verify", 
                  "--contact", "wxid_mock_friend" `
    -WorkingDirectory $root -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "wxapi.out") -RedirectStandardError (Join-Path $dir "wxapi.err")

Start-Sleep -Seconds 25
$out = Get-Content (Join-Path $dir "wxapi.out") -Raw
$err = Get-Content (Join-Path $dir "wxapi.err") -Raw
Stop-Process -Id $wxapi.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
Remove-Item Env:\WXPROTO_PIN_OVERRIDE_PEM -ErrorAction SilentlyContinue

Write-Host "`n===== rehearsal output ====="
Get-Content (Join-Path $dir "wxapi.out") | ForEach-Object { $_ }

$checks = @{
    "challenge was requested" = "login link"
    "the mock approved it"    = "exchanging credentials"
    "the self check ran"      = "read-only self check"
    "the text was accepted"   = "text accepted"
    "the image was accepted"  = "image accepted"
    "the video was accepted"  = "video accepted"
    "the voice was accepted"  = "voice accepted"
    "the round trip confirmed" = "round trip"
}
Write-Host "`n===== result ====="
$failed = 0
foreach ($name in $checks.Keys) {
    if ($out -match [regex]::Escape($checks[$name]) -or $err -match [regex]::Escape($checks[$name])) {
        Write-Host "ok    $name"
    } else {
        Write-Host "FAIL  $name (looked for '$($checks[$name])')"
        $failed++
    }
}
if ($failed -gt 0) { Write-Host "`nsome steps did not happen; see $dir\wxapi.err" } else { Write-Host "`nfull walkthrough rehearsed against the mock" }
exit $failed
