# Check the documentation against the code, so it cannot drift silently again.
#
#   scripts\check-docs.ps1
#
# Three drift bugs turned up today: the README promised four messages after the
# walkthrough started sending three, an endpoint list omitted a route that existed, and
# the integration guide believed a QR lives ten minutes. Each was cheap to fix and
# expensive to notice. This asserts the mechanical half of that:
#
#   1. every route the routers actually mount appears in the docs
#   2. the scrubbed personal identifiers never come back
#   3. the placeholder contact name is the one the docs use
#
# Exits non-zero on any failure so verify-all.ps1 can gate on it.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$problems = @()

# --- 1. routes vs docs -----------------------------------------------------
$routerSources = @(
    @{ File = "crates\wxapi\src\lib.rs";        Docs = @("docs\API.md", "README.md") },
    @{ File = "crates\wxapi\src\bin\wxapid.rs"; Docs = @("docs\INTEGRATION.md", "docs\API.md") }
)
foreach ($entry in $routerSources) {
    $source = Get-Content $entry.File -Raw
    $routes = [regex]::Matches($source, '\.route\(\s*"(/[^"]+)"') | ForEach-Object { $_.Groups[1].Value }
    $routes = $routes | Sort-Object -Unique
    $docText = ($entry.Docs | Where-Object { Test-Path $_ } | ForEach-Object { Get-Content $_ -Raw }) -join "`n"
    foreach ($route in $routes) {
        # The docs spell a session id as `$SID` or `<id>`, the router as `{id}`, and
        # query strings only ever appear in the docs - so compare the shape that is
        # left once the placeholders are stripped.
        # The docs spell a session id as `$SID` or `<id>` where the router has `{id}`,
        # and query strings only appear in the docs. What both sides share is the tail
        # after the last placeholder, so that is what gets compared.
        $stem = ($route -split "\?")[0]
        $lastBrace = $stem.LastIndexOf("}")
        if ($lastBrace -ge 0) { $stem = $stem.Substring($lastBrace + 1) }
        if ([string]::IsNullOrWhiteSpace($stem)) { $stem = $route }
        if (-not $docText.Contains($stem)) {
            $problems += "route $stem (from $($entry.File)) is not mentioned in $($entry.Docs -join ' or ')"
        }
    }
    Write-Host ("routes in {0}: {1}" -f $entry.File, $routes.Count)
}

# --- 2. the scrubbed identifiers stay scrubbed -----------------------------
# The needles are base64, not a secret: they are decoded at run time so the
# guard itself is not a copy of what it guards against.
$needles = @("d3hpZF80cGx2dg==", "MTEwMzgwODQ4Nw==", "Z2J5YW5kZ2lybHM=", "eW9zaGlrMQ==")
$forbidden = $needles | ForEach-Object { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) }
# This script holds the forbidden strings as needles, so it is not a place they
# can "leak back" to - scanning it would fail every run.
$tracked = git ls-files | Where-Object { $_ -ne "scripts/check-docs.ps1" }
foreach ($identifier in $forbidden) {
    $hit = $tracked | Where-Object { (Get-Content $_ -Raw -ErrorAction SilentlyContinue) -match [regex]::Escape($identifier) }
    if ($hit) {
        $problems += "tracked file(s) mention a scrubbed identifier: $($hit -join ', ')"
    }
}

# --- 3. the placeholder name ----------------------------------------------
$withPlaceholder = ($tracked | Where-Object { (Get-Content $_ -Raw -ErrorAction SilentlyContinue) -match "张三" }).Count
if ($withPlaceholder -lt 1) {
    $problems += "the placeholder contact name 张三 appears in no tracked file"
}

Write-Host ""
if ($problems.Count) {
    foreach ($problem in $problems) { Write-Host "FAIL  $problem" }
    Write-Host ""
    Write-Host "$($problems.Count) documentation problem(s)"
    exit 1
}
Write-Host "docs match the code: routes documented, nothing scrubbed leaked back"
exit 0
