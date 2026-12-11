# Print the installed client's cgi name -> number table, and compare it with the
# numbers this project sends.
#
#   scripts\cgi-table.ps1              # compare the calls we make
#   scripts\cgi-table.ps1 -All         # dump every entry the client knows
#
# See docs/CGI-NUMBERS.md for why a differing number is not a fault.
param([switch]$All)

$app = Join-Path $env:APPDATA "Tencent\xwechat"
if (-not (Test-Path $app)) { throw "no client data at $app" }

# Walk the net* directories by hand: a wildcard in the middle of -Path does not
# always resolve here, and -Recurse -Filter finds nothing at all.
$files = @()
foreach ($dir in (Get-ChildItem $app -Directory | Where-Object { $_.Name -like "net*" })) {
    $hostDir = Join-Path $dir.FullName "host"
    if (Test-Path $hostDir) {
        $files += Get-ChildItem $hostDir -Filter "cgi-mapping_*.xml" -ErrorAction SilentlyContinue
    }
}
if (-not $files) { throw "no cgi-mapping_*.xml under $app (is the 4.x client installed?)" }

$map = @{}
foreach ($f in $files) {
    $t = Get-Content $f.FullName -Raw
    foreach ($m in [regex]::Matches($t, '<cgi[^>]*reqid="(\d+)"[^>]*>([a-z0-9_]+)</cgi>')) {
        $map[$m.Groups[2].Value] = [int]$m.Groups[1].Value
    }
}
Write-Host ("client table: " + $map.Count + " entries from " + $files.Count + " file(s)")

if ($All) {
    $map.GetEnumerator() | Sort-Object Value | ForEach-Object { "{0,6}  {1}" -f $_.Value, $_.Name }
    return
}

$ours = [ordered]@{
    "getloginqrcode" = 502; "checkloginqrcode" = 503; "secmanualauth" = 282
    "secautoauth" = 763; "newsync" = 138; "newsendmsg" = 522
    "uploadmsgimg" = 110; "uploadvideo" = 149; "uploadvoice" = 127
    "getcdndns" = 379; "contactsync" = 8674; "initcontact" = 851
    "getcontact" = 182; "getchatroommemberdetail" = 551
    "extdeviceuploadlaninfo" = 22312; "pushloginurl" = 654
}
foreach ($k in $ours.Keys) {
    if (-not $map.ContainsKey($k)) { Write-Host ("  absent   {0,-24} ours {1}" -f $k, $ours[$k]) }
    elseif ($map[$k] -eq $ours[$k]) { Write-Host ("  match    {0,-24} {1}" -f $k, $ours[$k]) }
    else { Write-Host ("  DIFFER   {0,-24} ours {1}, client {2}" -f $k, $ours[$k], $map[$k]) }
}
Write-Host ""
Write-Host "Routing is by path, so a differing number is not a fault - see docs/CGI-NUMBERS.md."
