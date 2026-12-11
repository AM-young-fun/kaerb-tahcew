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

# Wait for the first run to finish logging in (the mock approves after a few
# polls) instead of guessing at a sleep, or the sends have not happened yet.
$account = Join-Path $dir "state\account.json"
for ($i = 0; $i -lt 60 -and -not (Test-Path $account); $i++) { Start-Sleep -Seconds 1 }
Start-Sleep -Seconds 12

$out = Get-Content (Join-Path $dir "wxapi.out") -Raw
$err = Get-Content (Join-Path $dir "wxapi.err") -Raw
Stop-Process -Id $wxapi.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
Remove-Item Env:\WXPROTO_PIN_OVERRIDE_PEM -ErrorAction SilentlyContinue

Write-Host "`n===== rehearsal output ====="
Get-Content (Join-Path $dir "wxapi.out") | ForEach-Object { $_ }

# Second start with the saved account: this must renew (secautoauth) instead of
# asking for another challenge, which is what every restart after the first login
# does.
$wxapi2 = Start-Process -FilePath (Join-Path $root "target\release\wxapi.exe") `
    -ArgumentList "--state-dir", (Join-Path $dir "state"), "--port", "8768", `
                  "--long-host", "127.0.0.1", "--short-host", "127.0.0.1" `
    -WorkingDirectory $root -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "second.out") -RedirectStandardError (Join-Path $dir "second.err")
Start-Sleep -Seconds 15
$second = Get-Content (Join-Path $dir "second.out") -Raw
Stop-Process -Id $wxapi2.Id -Force -ErrorAction SilentlyContinue

$checks = @{
    "challenge was requested" = "login link"
    "the mock approved it"    = "exchanging credentials"
    "the self check ran"      = "read-only self check"
    "the text was accepted"   = "text accepted"
    "the image was accepted"  = "image accepted"
    "the video was accepted"  = "video accepted"
    "the voice was accepted"  = "voice accepted"
    "the round trip confirmed" = "round trip"
    "the second start renewed" = "续期"
    "the second start did not re-scan" = "已保存的登录态"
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
if ($second -notmatch "login link") {
    Write-Host "note: the second start asked for no new challenge, as it should"
}
if ($second -notmatch [regex]::Escape([char]0x7eed + [char]0x671f)) {
    Write-Host "`n===== second start output ====="
    Get-Content (Join-Path $dir "second.out") | ForEach-Object { $_ }
    Get-Content (Join-Path $dir "second.err") | Select-Object -Last 6 | ForEach-Object { $_ }
}
if ($failed -gt 0) { Write-Host "`nsome steps did not happen; see $dir\wxapi.err" } else { Write-Host "`nfull walkthrough rehearsed against the mock" }
exit $failed
