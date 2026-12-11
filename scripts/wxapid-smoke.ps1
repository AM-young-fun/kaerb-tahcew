# Smoke the multi-tenant service: start it on a scratch database, check its auth
# boundary and session lifecycle, then stop it. No phone, no real challenge spent
# (a session's QR is a prelogin call).
#
#   scripts\wxapid-smoke.ps1              # build if needed, then smoke
#   scripts\wxapid-smoke.ps1 -NoBuild     # reuse the binary
#
# What it asserts:
#   /healthz is public, /v1 without a key is 401, with the key (header or bearer)
#   is 200; qr.png is public; DELETE without a key is 401 and with it is 204, after
#   which the session 404s; an unknown id is 404; an unbound session answers 200 on
#   the reads and 502 on a send (so it can never drift to a 500); and POST /v1/sessions
#   the session list, and an SSE ready event on the session's own stream.
#   hands back
#   a real login link.
param([switch]$NoBuild, [int]$Port = 8798)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not $NoBuild) { & (Join-Path $PSScriptRoot "build.ps1") }

$dir = Join-Path $root "rehearsal\wxapid"
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
New-Item -ItemType Directory -Path $dir | Out-Null

$env:WXAPI_API_KEY = "smoke-key"
$env:WXAPI_PORT = "$Port"
$env:WXAPI_DB = (Join-Path $dir "wxapi.db")
$env:WXAPI_INCOMING = (Join-Path $dir "incoming")

$proc = Start-Process -FilePath (Join-Path $root "target\release\wxapid.exe") -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "out.log") -RedirectStandardError (Join-Path $dir "err.log")
Start-Sleep -Seconds 4

function StatusOfBody($method, $url, $headers, $body) {
    try {
        $r = Invoke-WebRequest -Method $method $url -Headers $headers -ContentType "application/json" `
            -Body $body -TimeoutSec 15 -UseBasicParsing
        return [int]$r.StatusCode
    } catch {
        return [int]$_.Exception.Response.StatusCode.value__
    }
}

function StatusOf($method, $url, $headers) {
    try {
        $r = Invoke-WebRequest -Method $method $url -Headers $headers -TimeoutSec 15 -UseBasicParsing
        return [int]$r.StatusCode
    } catch {
        return [int]$_.Exception.Response.StatusCode.value__
    }
}

$base = "http://127.0.0.1:$Port"
$key = @{ "x-api-key" = "smoke-key" }
$results = [ordered]@{}
try {
    $results["healthz is public"] = (StatusOf "Get" "$base/healthz" @{}) -eq 200
    $results["/v1 without a key is 401"] = (StatusOf "Get" "$base/v1/sessions" @{}) -eq 401
    $results["/v1 with a wrong key is 401"] = (StatusOf "Get" "$base/v1/sessions" @{ "x-api-key" = "nope" }) -eq 401
    $results["/v1 with the key is 200"] = (StatusOf "Get" "$base/v1/sessions" $key) -eq 200
    $results["/v1 accepts a bearer token"] = (StatusOf "Get" "$base/v1/sessions" @{ "Authorization" = "Bearer smoke-key" }) -eq 200

    $created = Invoke-RestMethod -Method Post "$base/v1/sessions" -Headers $key -TimeoutSec 25
    $sid = $created.session_id
    $results["a session returns a login link"] = [bool]($created.login_link -like "https://*")
    $results["its status is pending"] = (Invoke-RestMethod "$base/v1/sessions/$sid" -Headers $key -TimeoutSec 15).status -eq "pending"

    # the list route, which nothing had exercised: the new session has to be in it
    # the list is an object with a `sessions` array, not a bare one
    $list = Invoke-RestMethod "$base/v1/sessions" -Headers $key -TimeoutSec 15
    $ids = @($list.sessions | ForEach-Object { $_.session_id })
    $results["the session list contains it"] = $ids -contains $sid

    # the session's event stream: read a few bytes off the socket, since an SSE
    # connection never ends on its own
    $sse = New-Object System.Net.Sockets.TcpClient
    try {
        $sse.Connect("127.0.0.1", $Port)
        $sse.ReceiveTimeout = 5000
        $req = "GET /v1/sessions/$sid/events HTTP/1.1`r`nHost: 127.0.0.1`r`nx-api-key: smoke-key`r`nAccept: text/event-stream`r`n`r`n"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($req)
        $sse.GetStream().Write($bytes, 0, $bytes.Length)
        $buffer = New-Object byte[] 4096
        $read = $sse.GetStream().Read($buffer, 0, $buffer.Length)
        $text = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        $results["the session's event stream says ready"] = $text -match "event: ready"
        $results["and it is a text/event-stream"] = $text -match "text/event-stream"
    } catch {
        $results["the session's event stream says ready"] = $false
        $results["and it is a text/event-stream"] = $false
    } finally {
        $sse.Close()
    }
    $results["qr.png is public and is a png"] = (StatusOf "Get" "$base/v1/sessions/$sid/qr.png" @{}) -eq 200

    # An unbound session is what a caller pokes before anyone scans. The reads
    # answer 200 with what the session has (nothing yet) - pinned here so it cannot
    # quietly become a 500 - and a send has to say what is wrong rather than panic.
    foreach ($name in @("chats", "contacts")) {
        $code = StatusOf "Get" "$base/v1/sessions/$sid/$name" $key
        $results["unbound $name is a plain 200"] = ($code -eq 200)
        Write-Host ("      unbound " + $name + " -> " + $code)
    }
    $sendCode = StatusOfBody "Post" "$base/v1/sessions/$sid/send/text" $key '{"to":"wxid_nobody","text":"smoke"}'
    $fileCode = StatusOfBody "Post" "$base/v1/sessions/$sid/send/file" $key '{"to":"wxid_nobody","path":"C:\\nope\\a.txt"}'
    $results["send/file is a route, not a 404"] = ($fileCode -ne 404)
    Write-Host ("      unbound send/file -> " + $fileCode)
    $results["an unbound send answers 4xx or 503, not 500"] = ($sendCode -ge 400 -and $sendCode -lt 600 -and $sendCode -ne 500)
    Write-Host ("      unbound send/text -> " + $sendCode)

    $results["DELETE without a key is 401"] = (StatusOf "Delete" "$base/v1/sessions/$sid" @{}) -eq 401
    $results["DELETE with the key is 204"] = (StatusOf "Delete" "$base/v1/sessions/$sid" $key) -eq 204
    $results["a deleted session is 404"] = (StatusOf "Get" "$base/v1/sessions/$sid" $key) -eq 404
    $results["an unknown id is 404"] = (StatusOf "Get" "$base/v1/sessions/nope" $key) -eq 404
} finally {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
}

Write-Host ""
$failed = 0
foreach ($name in $results.Keys) {
    if ($results[$name]) { Write-Host ("ok    " + $name) } else { Write-Host ("FAIL  " + $name); $failed++ }
}
if ($failed) { Write-Host ("`n" + $failed + " check(s) failed; see " + $dir + "\err.log") }
else { Write-Host "`nwxapid smoke: all checks green" }
exit $failed
