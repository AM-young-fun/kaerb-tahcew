# Run every check this project has, in one go, and print a summary.
#
#   scripts\verify-all.ps1              # build first
#   scripts\verify-all.ps1 -NoBuild     # reuse the binaries
#                                      (release: the rehearsal and the smoke drive
#                                       those, so build release first)
#   scripts\verify-all.ps1 -SkipLive    # skip the three probes that touch WeChat
#
# This is the script behind the dated "last full verification" line in
# docs/STATUS.md: unit tests, clippy, the offline rehearsal, the daemon smoke, and
# (unless -SkipLive) the three live probes. Nothing here needs a phone, and nothing
# sends a message.
param([switch]$NoBuild, [switch]$SkipLive)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
# Same toolchain setup as build.ps1, so -NoBuild still has a working cargo.
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
$gccDir = Join-Path $rustupHome 'toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
$mingwBin = 'C:\tools\mingw\w64devkit\bin'
if (Test-Path (Join-Path $gccDir 'x86_64-w64-mingw32-gcc.exe')) {
    $env:PATH = "$cargoBin;$gccDir;$mingwBin;$env:PATH"
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = Join-Path $gccDir 'x86_64-w64-mingw32-gcc.exe'
    $env:CC = Join-Path $mingwBin 'gcc.exe'
    $env:AR = Join-Path $mingwBin 'ar.exe'
}
if (-not $NoBuild) { & (Join-Path $PSScriptRoot "build.ps1") }

# PowerShell 5.1 will not take quoted keys inside a hashtable literal, so these are
# built by assignment. The value is a regex that marks a check as failed.
$verdicts = @{}
$patterns = @{}
$patterns["unit tests"] = "test result: FAILED|panicked"
$patterns["clippy"] = "^error"
$patterns["rehearsal (wxapi, offline)"] = "FAIL  |some steps did not happen"
$patterns["smoke (wxapid, offline)"] = "FAIL  |check\(s\) failed"
$patterns["docs match the code"] = "FAIL  |documentation problem"
if (-not $SkipLive) {
    $patterns["live probe: prelogin"]    = "panicked|unsupported"
    $patterns["live probe: cgi routing"] = "panicked|unsupported"
    $patterns["live probe: authed"]      = "panicked|unsupported"
}

$bodies = @{
    "unit tests"                     = { cargo test 2>&1 | Select-String "test result:" }
    "clippy"                         = { cargo clippy --release --all-targets 2>&1 | Select-String "^warning:|^error:" | Measure-Object -Line }
    "rehearsal (wxapi, offline)"     = { powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "rehearse.ps1") -NoBuild 2>&1 | Select-String "FAIL|full walkthrough|some steps" }
    "smoke (wxapid, offline)"        = { powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "wxapid-smoke.ps1") -NoBuild 2>&1 | Select-String "FAIL|all checks|failed" }
    "docs match the code"            = { powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "check-docs.ps1") 2>&1 | Select-String "FAIL|docs match" }
    "live probe: prelogin"           = { cargo run --quiet --example prelogin_probe 2>&1 | Select-String "MATCH|panicked" }
    "live probe: cgi routing"        = { cargo run --quiet --example cgi_dispatch_probe 2>&1 | Select-String "challenge|panicked" }
    "live probe: authed"             = { cargo run --quiet --example login_probe 2>&1 | Select-String "code=|panicked" }
}

foreach ($name in $patterns.Keys) {
    Write-Host "`n=== $name ==="
    $out = (& $bodies[$name] 2>&1 | Out-String)
    $ok = -not ($out -match $patterns[$name])
    # a check that produced no output at all is not a pass
    if ([string]::IsNullOrWhiteSpace($out)) { $ok = $false; $out = "(no output)" }
    $verdicts[$name] = $ok
    $out.Trim() -split "`n" | Select-Object -Last 3 | ForEach-Object { "    " + $_.Trim() }
}

Write-Host "`n===== summary ====="
$failed = 0
foreach ($name in $verdicts.Keys) {
    if ($verdicts[$name]) { Write-Host "ok    $name" } else { Write-Host "FAIL  $name"; $failed++ }
}
if ($failed) { Write-Host "`n$failed of $($verdicts.Count) failed" } else { Write-Host "`nall $($verdicts.Count) green" }
exit $failed
