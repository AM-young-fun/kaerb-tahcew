# Build wxproto/wxapi with the rustup `windows-gnu` toolchain.
#
# Why this exists: a bare `cargo build` fails on a fresh checkout here. The gnu
# target needs a mingw-w64 `dlltool`, `as` and `gcc` on PATH, and the linker must
# be the toolchain's own self-contained gcc (a standalone mingw gcc lacks
# `libgcc_eh`). rustup sets none of that up.
#
# On Linux there is nothing to do: a plain `cargo build --release` works.

param([string] $Profile = 'release', [switch] $KeepServer)

# Windows PowerShell 5.1 turns a native program's stderr into an ErrorRecord, so
# `Stop` would abort on cargo's first progress line. Validate explicitly instead.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
$toolchain = Join-Path $rustupHome 'toolchains\stable-x86_64-pc-windows-gnu'
$gccDir = Join-Path $toolchain 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
if (-not (Test-Path $gccDir)) {
    throw "rustup gnu toolchain not found at $toolchain (rustup toolchain install stable-x86_64-pc-windows-gnu)"
}

# The toolchain's self-contained gcc cannot assemble import libraries on its own,
# so real mingw binutils have to be reachable for `dlltool` and `as`.
$mingwBin = $null
foreach ($candidate in @('C:\tools\mingw\w64devkit\bin', (Join-Path $root 'third_party\w64devkit\bin'))) {
    if (Test-Path (Join-Path $candidate 'dlltool.exe')) { $mingwBin = $candidate; break }
}
if (-not $mingwBin) {
    $onPath = Get-Command dlltool.exe -ErrorAction SilentlyContinue
    if ($onPath) { $mingwBin = Split-Path $onPath.Source }
}
if (-not $mingwBin) {
    throw 'no mingw-w64 binutils found; install w64devkit (bin dir on PATH, or C:\tools\mingw\w64devkit\bin)'
}

$env:PATH = "$cargoBin;$gccDir;$mingwBin;$env:PATH"
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = Join-Path $gccDir 'x86_64-w64-mingw32-gcc.exe'
$env:CC = Join-Path $mingwBin 'gcc.exe'
$env:AR = Join-Path $mingwBin 'ar.exe'

# A running wxapi.exe locks the output file, and cargo cannot overwrite it.
if (-not $KeepServer) {
    $running = Get-Process wxapi -ErrorAction SilentlyContinue
    if ($running) {
        Write-Host "stopping $($running.Count) running wxapi.exe so the output can be replaced"
        $running | Stop-Process -Force
        Start-Sleep -Milliseconds 800
    }
}

Write-Host "cargo  : $(Join-Path $cargoBin 'cargo.exe')"
Write-Host "linker : $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"
Write-Host "mingw  : $mingwBin"

if ($Profile -eq 'debug') {
    & (Join-Path $cargoBin 'cargo.exe') build
} else {
    & (Join-Path $cargoBin 'cargo.exe') build --release
}
exit $LASTEXITCODE
