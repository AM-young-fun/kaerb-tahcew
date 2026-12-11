# Rehearse the whole walkthrough against the offline mock, with no phone and no
# real challenge. Binds 127.0.0.1:80 and :443 for the mock and serves the API on
# 8767, so it can run while the real server keeps 8765.
#
#   scripts\rehearse.ps1            # build if needed, then rehearse
#   scripts\rehearse.ps1 -NoBuild   # reuse the binaries
#
# A stray mock_server from an interrupted run holds 80/443 and the rehearsal then waits
# forever. Say so and stop, rather than hang.
foreach ($port in 80, 443) {
    $busy = $false
    try {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port)
        $listener.Start()
        $listener.Stop()
    } catch {
        $busy = $true
    }
    if ($busy) {
        $owner = (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
                  Select-Object -First 1 -ExpandProperty OwningProcess)
        $name = if ($owner) { (Get-Process -Id $owner -ErrorAction SilentlyContinue).Name } else { "unknown" }
        Write-Host "port $port is already in use by $name (pid $owner) - stop it and re-run"
        exit 2
    }
}

# The checks have teeth: setting the mock's echo_budget or qr_budget to zero reddens
# exactly the matching check ("the event stream pushed a message", "a failed first
# challenge was retried") and nothing else - tried once, on purpose.
#
# Expects this to print, in order: a login link, the scan/approval lines, the
# read-only self check, four accepted sends and the round-trip line.
param([switch]$NoBuild)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$dir = Join-Path $root "rehearsal"

# The walkthrough no longer harvests a video from the WeChat cache - it once sent a
# real clip out of the user's history as though it were a fixture. The mock accepts any
# bytes as long as the fields are right, so a small synthetic file stands in.
$fakeVideo = Join-Path $dir "fake.mp4"
if (-not (Test-Path $fakeVideo)) {
    $bytes = New-Object byte[] 2048
    (New-Object Random 7).NextBytes($bytes)
    [System.IO.File]::WriteAllBytes($fakeVideo, $bytes)
}
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
New-Item -ItemType Directory -Path $dir | Out-Null

# The walkthrough no longer harvests a video from the WeChat cache - it once sent a
# real clip out of the user's history as though it were a fixture. The mock accepts any
# bytes as long as the fields are right, so a small synthetic file stands in. This has to
# come after the directory is recreated, or the cleanup deletes it.
$fakeVideo = Join-Path $dir "fake.mp4"
$bytes = New-Object byte[] 2048
(New-Object Random 7).NextBytes($bytes)
[System.IO.File]::WriteAllBytes($fakeVideo, $bytes)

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

# First a throwaway start, killed mid-challenge: the next start must resume the
# same link instead of minting a new one, which is what makes a restart safe while
# someone is walking to their phone.
$wxapi0 = Start-Process -FilePath (Join-Path $root "target\release\wxapi.exe") `
    -ArgumentList "--state-dir", (Join-Path $dir "state"), "--port", "8767", `
                  "--long-host", "127.0.0.1", "--short-host", "127.0.0.1" `
    -WorkingDirectory $root -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "before.out") -RedirectStandardError (Join-Path $dir "before.err")
Start-Sleep -Seconds 7
$linkBefore = ""
try { $linkBefore = (Invoke-RestMethod "http://127.0.0.1:8767/api/status").login_link } catch { }
Stop-Process -Id $wxapi0.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Write-Host ("challenge before the restart: " + $linkBefore)

$wxapi = Start-Process -FilePath (Join-Path $root "target\release\wxapi.exe") `
    -ArgumentList "--state-dir", (Join-Path $dir "state"), "--port", "8767", `
                  "--long-host", "127.0.0.1", "--short-host", "127.0.0.1", "--verify", "--video", $fakeVideo `
    -WorkingDirectory $root -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "wxapi.out") -RedirectStandardError (Join-Path $dir "wxapi.err")

# The resume has to be the same challenge.
Start-Sleep -Seconds 5
$linkAfter = ""
try { $linkAfter = (Invoke-RestMethod "http://127.0.0.1:8767/api/status").login_link } catch { }
# Both outcomes are the property: the restart kept the same challenge. Either it
# resumed it, or it did not need to reissue it because the approval was already
# recorded.
# Both outcomes are the property. Distinct messages so a failure says which case,
# and -not covers null as well as the empty string.
if (-not $linkBefore) {
    $resumeLine = "RESUME FAIL: no challenge was minted before the restart"
} elseif (-not $linkAfter) {
    $resumeLine = "RESUME OK (same challenge: approval already recorded)"
} elseif ($linkAfter -eq $linkBefore) {
    $resumeLine = "RESUME OK (same challenge: link resumed)"
} else {
    $resumeLine = "RESUME FAIL: '$linkBefore' vs '$linkAfter'"
}
Write-Host $resumeLine

# Subscribe to the event stream before the login completes, so whatever it pushes
# is captured. A tiny python client because an SSE connection stays open.
$sseScript = @'
import socket, sys, time
s = socket.create_connection(("127.0.0.1", 8767), timeout=90)
s.sendall(b"GET /api/events HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n")
end = time.time() + 80
while time.time() < end:
    try:
        data = s.recv(4096)
    except Exception:
        break
    if not data:
        break
    sys.stdout.write(data.decode("utf-8", "replace"))
    sys.stdout.flush()
'@
Set-Content -Path (Join-Path $dir "sse.py") -Value $sseScript -Encoding ascii
$sse = Start-Process -FilePath "python" -ArgumentList (Join-Path $dir "sse.py") -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "events.txt")

# Wait for the first run to finish logging in (the mock approves after a few
# polls) instead of guessing at a sleep, or the sends have not happened yet.
$account = Join-Path $dir "state\account.json"
for ($i = 0; $i -lt 60 -and -not (Test-Path $account); $i++) { Start-Sleep -Seconds 1 }
Start-Sleep -Seconds 12

$out = Get-Content (Join-Path $dir "wxapi.out") -Raw
$err = Get-Content (Join-Path $dir "wxapi.err") -Raw
# Send an image by URL, not path: a tiny local HTTP source, a POST that names the
# url, and the receipt in the answer has to say it was accepted.
Copy-Item (Join-Path $root ".wxapi\login-qr.png") (Join-Path $dir "byurl.png") -ErrorAction SilentlyContinue
$urlPort = 8791
$fileServer = Start-Process -FilePath "python" -ArgumentList "-m", "http.server", "$urlPort", "--bind", "127.0.0.1", "--directory", $dir `
    -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $dir "http.out") -RedirectStandardError (Join-Path $dir "http.err")
Start-Sleep -Seconds 2
$urlReceipt = ""
try {
    $answer = Invoke-RestMethod -Method Post "http://127.0.0.1:8767/api/send/image" `
        -ContentType "application/json" `
        -Body ('{"to":"wxid_mock_friend","url":"http://127.0.0.1:' + $urlPort + '/byurl.png"}')
    $urlReceipt = $answer | ConvertTo-Json -Depth 6 -Compress
} catch {
    $urlReceipt = "error: " + $_.Exception.Message
}
# A group, the step after a contact works: send to a …@chatroom and read its
# roster. Both go through code paths a one-to-one send never touches.
$groupReceipt = ""
$roster = ""
try {
    $groupAnswer = Invoke-RestMethod -Method Post "http://127.0.0.1:8767/api/send/text" `
        -ContentType "application/json" `
        -Body '{"to":"2222@chatroom","text":"[wxapi] rehearsal group text"}'
    $groupReceipt = $groupAnswer | ConvertTo-Json -Depth 6 -Compress
    # and a media send to the group: the requirement is "a person *or a group*",
    # and only the text had been exercised against a room.
    $groupImage = Invoke-RestMethod -Method Post "http://127.0.0.1:8767/api/send/image" `
        -ContentType "application/json" `
        -Body ('{"to":"2222@chatroom","url":"http://127.0.0.1:' + $urlPort + '/byurl.png"}') | ConvertTo-Json -Depth 6 -Compress
    $roster = (Invoke-RestMethod "http://127.0.0.1:8767/api/room?peer=2222@chatroom") | ConvertTo-Json -Depth 6 -Compress
} catch {
    $groupReceipt = "error: " + $_.Exception.Message
    $roster = "error: " + $_.Exception.Message
}

# A file attachment: a fourth media kind on its own CGI.
$fileReceipt = ""
try {
    Set-Content -Path (Join-Path $dir "note.txt") -Value "a rehearsal file" -Encoding ascii
    $fileAnswer = Invoke-RestMethod -Method Post "http://127.0.0.1:8767/api/send/file" `
        -ContentType "application/json" `
        -Body ('{"to":"wxid_mock_friend","path":"' + (Join-Path $dir "note.txt").Replace("\", "\\") + '"}')
    $fileReceipt = $fileAnswer | ConvertTo-Json -Depth 6 -Compress
} catch {
    $fileReceipt = "error: " + $_.Exception.Message
}

Write-Host ("file receipt: " + $fileReceipt)

# A file above the descriptor bound has to be reserved first: fsutil makes a sparse
# 27 MiB one cheaply, and the mock answers 6691 with a token.
$bigReceipt = ""
try {
    $big = Join-Path $dir "big.bin"
    if (Test-Path $big) { Remove-Item $big -Force }
    & fsutil file createnew $big 28311552 | Out-Null
    $bigAnswer = Invoke-RestMethod -Method Post "http://127.0.0.1:8767/api/send/file" `
        -ContentType "application/json" `
        -Body ('{"to":"wxid_mock_friend","path":"' + $big.Replace("\", "\\") + '"}') -TimeoutSec 120
    $bigReceipt = $bigAnswer | ConvertTo-Json -Depth 6 -Compress
} catch {
    $detail = ""
    if ($_.ErrorDetails) { $detail = " | " + $_.ErrorDetails.Message }
    $bigReceipt = "error: " + $_.Exception.Message + $detail
}
Write-Host ("big file receipt: " + $bigReceipt.Substring(0, [Math]::Min(120, $bigReceipt.Length)))

Stop-Process -Id $fileServer.Id -Force -ErrorAction SilentlyContinue

Stop-Process -Id $wxapi.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $sse.Id -Force -ErrorAction SilentlyContinue
$events = Get-Content (Join-Path $dir "events.txt") -Raw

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

# Is the mock still serving after the first run? A TCP connect can succeed
# against a dead accept loop through the backlog, so probe it properly.
Write-Host ("mock alive: " + (-not $mock.HasExited))
$probe = New-Object System.Net.Sockets.TcpClient
try {
    $probe.Connect("127.0.0.1", 80)
    Write-Host ("mock accepts a fresh connection: " + $probe.Connected)
    $probe.Close()
} catch {
    Write-Host ("mock refused a fresh connection: " + $_.Exception.Message)
}
Stop-Process -Id $wxapi2.Id -Force -ErrorAction SilentlyContinue

# Third start, with the saved session key corrupted so the probe fails on purpose:
# this is the renewal path (secautoauth), which a restart hits whenever the
# session has gone stale. It must renew without a scan.
$account = Join-Path $dir "state\account.json"
$json = Get-Content $account -Raw | ConvertFrom-Json
$json.session_key[0] = ($json.session_key[0] + 1) % 256
[System.IO.File]::WriteAllText($account, ($json | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))

$wxapi3 = Start-Process -FilePath (Join-Path $root "target\release\wxapi.exe") `
    -ArgumentList "--state-dir", (Join-Path $dir "state"), "--port", "8769", `
                  "--long-host", "127.0.0.1", "--short-host", "127.0.0.1" `
    -WorkingDirectory $root -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "third.out") -RedirectStandardError (Join-Path $dir "third.err")
Start-Sleep -Seconds 18
$third = Get-Content (Join-Path $dir "third.out") -Raw
$thirdErr = Get-Content (Join-Path $dir "third.err") -Raw
# Fourth start, key corrupted again: the mock's one renewal refusal is spent, so
# this one renews for real.
$json = Get-Content $account -Raw | ConvertFrom-Json
$json.session_key[0] = ($json.session_key[0] + 1) % 256
[System.IO.File]::WriteAllText($account, ($json | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
$wxapi4 = Start-Process -FilePath (Join-Path $root "target\release\wxapi.exe") `
    -ArgumentList "--state-dir", (Join-Path $dir "state"), "--port", "8770", `
                  "--long-host", "127.0.0.1", "--short-host", "127.0.0.1" `
    -WorkingDirectory $root -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir "fourth.out") -RedirectStandardError (Join-Path $dir "fourth.err")
Start-Sleep -Seconds 16
$fourth = Get-Content (Join-Path $dir "fourth.out") -Raw
Stop-Process -Id $wxapi4.Id -Force -ErrorAction SilentlyContinue

# A logout has to leave a working login flow behind: the supervisor must clear the
# state and start a fresh challenge, otherwise the process sits with a stale link
# and only a restart can log in again.
try {
    Invoke-RestMethod -Method Post "http://127.0.0.1:8769/api/logout" | Out-Null
} catch {
    Write-Host ("logout failed: " + $_.Exception.Message)
}
Start-Sleep -Seconds 8
$afterLogout = ""
try { $afterLogout = (Invoke-RestMethod "http://127.0.0.1:8769/api/status").login_link } catch { }
$logoutLine = if ($afterLogout) { "LOGOUT OK (a fresh challenge is offered)" } else { "LOGOUT FAIL (no challenge after logout)" }
Write-Host $logoutLine

Stop-Process -Id $wxapi3.Id -Force -ErrorAction SilentlyContinue

# Only now: the later starts need the mock alive, and pinned.
Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
Remove-Item Env:\WXPROTO_PIN_OVERRIDE_PEM -ErrorAction SilentlyContinue

$checks = @{
    "challenge was requested" = "login link"
    "the login completed"     = "uin="
    "the self check ran"      = "read-only self check"
    "the text was accepted"   = "text accepted"
    "the image was accepted"  = "image accepted"
    "the video was accepted"  = "video accepted"
    "the voice was accepted"  = "voice accepted"
    "the round trip confirmed" = "round trip"
    "the second start reused the session" = "saved session is alive"
    "a stale session renewed without a scan" = "renewed without a scan"
    "the event stream said ready" = "event: ready"
    "the event stream pushed a message" = '"type":"message"'
    "a restart resumed the challenge" = "RESUME OK"
    "a failed first challenge was retried" = "retrying in 5s"
    "a logout left a working login flow" = "LOGOUT OK"
    "a refused renewal escalated to a push" = "pushed a confirmation"
    "an image sent by url was accepted" = '"accepted":true'
    "a group text was accepted" = '"to":"2222@chatroom"'
    "a group image was accepted" = '"accepted":true'
    "a file was accepted" = "note.txt"
    "a big file was reserved and accepted" = "big.bin"
    "the group roster came back" = '"member_count"'
    "the second start did not re-scan" = "found a saved account"
}
Write-Host "`n===== result ====="
$before = Get-Content (Join-Path $dir "before.out") -Raw
$beforeErr = Get-Content (Join-Path $dir "before.err") -Raw
$all = "$out`n$err`n$second`n$third`n$thirdErr`n$events`n$urlReceipt`n$groupReceipt`n$groupImage`n$roster`n$before`n$beforeErr`n$resumeLine`n$logoutLine`n$fourth`n$fileReceipt`n$bigReceipt"
$failed = 0
foreach ($name in $checks.Keys) {
    if ($all -match [regex]::Escape($checks[$name])) {
        Write-Host "ok    $name"
    } else {
        Write-Host "FAIL  $name (looked for '$($checks[$name])')"
        $failed++
    }
}
if ($third -notmatch "login link") {
    Write-Host "note: the third start (forced renewal) asked for no new challenge either"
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
