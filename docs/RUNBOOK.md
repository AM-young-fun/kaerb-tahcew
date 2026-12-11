# Runbook

Everything here is on this machine and already verified. Follow the numbered
steps; each one says what you should see and what to do if you do not.

## 0. The server is already running

    http://127.0.0.1:8765          bound to loopback only

It is a single `wxapi.exe --state-dir state --port 8765 --verify` process. If you
want to restart it from scratch:

    scripts\run.ps1                            # build, print the QR, scan, then verify

`--verify` means: the moment a login lands, run the read-only self check and send
**one** text to 张三. Nothing else sends anything.

## 1. Scan

The QR is a file, so it does not matter that the console has scrolled:

    .wxapi\login-qr.png        the image to scan
    .wxapi\login-link.txt      the same challenge as a link
    http://127.0.0.1:8765/api/qr     the PNG as an HTTP response

Scan it with WeChat. The device will show up as `Mia's MacBookPro` (or whatever
`state\device-name.txt` holds) rather than `wxapi`.

\GET /api/status\ also reports \login_phase\ - \pending\, \scanned\ or
\pproved\ - so a script can tell 'not scanned yet' from 'waiting for you to
confirm' without reading the console.

A challenge lives about **three minutes** and the service then answers -2007,
so the file is replaced that often; polling the last six keeps detecting a scan
on them, but it does not revive an expired code. **Read login-qr.png right
before scanning.** /api/status reports challenge_age_seconds if you want to
check.

## 2. What the console says, step by step

    [mmtls] server signature verified      线路通
    登录链接 / login link: https://...     新挑战
    已扫码，请在手机上点确认               你扫上了，等你确认
    手机已确认授权                         确认了，开始换凭证

Then the post-login block, which sends nothing until the end:

    -- 只读自检 / read-only self check --
    联系人明细: N 个
    同步自检: ... 条命令, cursor ... 命令号分布 {...}
    心跳自检 / heartbeat ok: 服务端建议间隔 Ns, selector N（我们目前每 8s 同步一次）
    -- CDN 上传自检（不发消息）/ CDN self check, sends nothing --
      CDN 上传自检通过 / probe ok: {...}
      SILK 编码自检 / encoder ok: N 字节 ...
    ===== 自动验收 / automated verification =====
    目标联系人 / target: 张三 (wxid_...)
    文本已发送并确认 / text accepted: id=... dest_ok=true client_id_ok=true
    图片已发送并确认 / image accepted: id=...
    视频已发送并确认 / video accepted: id=... (取自 ...)
    语音已发送并确认 / voice accepted: id=...
    闭环确认 / round trip: 会话里已有该对象 (unread=0, is_group=false, last="…")

If you see the round trip line, the whole chain works: contacts, sync, the CDN
upload, and messages the conversation actually carries. The round trip only
confirms; if it says the row is not there yet, the service simply relayed it on a
later sync.

## 3. If it stops somewhere

| last line | meaning | do |
| --- | --- | --- |
| nothing new after the link | not scanned yet | rescan `login-qr.png` |
| `已扫码` but never `已确认` | waiting on your phone | tap confirm in WeChat |
| `secmanualauth returned -5` + `服务端说明` | credentials refused, and the service says why | read the message; rescanning gives fresh credentials |
| `登录服务要求切换机房 / redirecting to ...` | normal, once | nothing, it retries by itself |
| `服务端要求局域网校验` | normal risk proof | nothing, it is answered automatically |
| `通讯录`/`同步`/`CDN` lines missing `通过` | that step failed, and the error is printed | send me that line |
| `!! 通讯录里没找到 "张三"` | name resolution missed | the count is printed; try the exact remark or wxid |
| `换凭证失败（第 N 次）` | the exchange failed, and it retries in place | nothing for N < 3; at 3 the approval is on disk, so a restart retries without a new scan |
| `[lan] 已上报 192.168.x.x:80xx` | normal LAN proof, with a port that is really bound | nothing. If the phone cannot reach it, the flow continues anyway |
| `contactsync 返回空，回退到 initcontact 遍历` | normal fallback, but slower | nothing; it prints progress every 50 batches |
| `!! 文本被拒` / `!! 图片被拒` | the server answered, but not with an acceptance | the receipt is printed; send by hand to retry |
| `接管了别处写入的会话` | another copy of the binary logged in first | nothing, this process adopted it (and sent nothing) |

A *prelogin* call (challenge, poll, credential exchange) retries once on a
transport hiccup. An *authenticated* call does not: a resent media range could put
a second copy in front of the contact. So if a send fails, send it again by hand
rather than expecting the process to.

## 4. Sending by hand

    curl -s -X POST http://127.0.0.1:8765/api/selftest   # re-run the read-only check
    # before a scan this answers 502 "not logged in" - that is the endpoint working
    curl -s http://127.0.0.1:8765/api/status
    curl -s http://127.0.0.1:8765/api/contacts | jq '.[].display'   # a bare array
    curl -s http://127.0.0.1:8765/api/chats | jq '.chats[] | {display, unread, last_text}'

    # the same two without jq, which this machine does not have:
    (Invoke-RestMethod http://127.0.0.1:8765/api/contacts) | Select-Object display
    (Invoke-RestMethod http://127.0.0.1:8765/api/chats).chats | Select-Object display, unread, last_text
    curl -s -X POST http://127.0.0.1:8765/api/send/text \
         -H 'content-type: application/json' \
         -d '{"to":"张三","text":"hello from wxapi"}'

(`jq` is optional and is not installed here; the JSON is readable without it, and
the PowerShell equivalents above need nothing.)

`to` takes a display name (tolerant matching), a remark, a nickname or a wxid -
and after a sync, a wxid you have been chatting with. Ambiguous names print the
candidates instead of guessing.

Media, same shape:

    curl -s -X POST http://127.0.0.1:8765/api/probe/image \
         -H 'content-type: application/json' -d '{"path":"C:\\pics\\a.jpg"}'
    curl -s -X POST http://127.0.0.1:8765/api/send/image \
         -H 'content-type: application/json' -d '{"to":"张三","path":"C:\\pics\\a.jpg"}'
    curl -s -X POST http://127.0.0.1:8765/api/send/video \
         -H 'content-type: application/json' -d '{"to":"张三","path":"C:\\v\\a.mp4","seconds":5}'
    curl -s -X POST http://127.0.0.1:8765/api/send/voice \
         -H 'content-type: application/json' -d '{"to":"张三","path":"C:\\a.silk","duration_ms":1200}'

Voice wants SILK; a 16 kHz mono WAV is converted for you.

## 5. Groups

Once a person works, point the same endpoints at a room id (`...@chatroom`). A room
id is also accepted as a display name, like a contact.

```powershell
(Invoke-RestMethod http://127.0.0.1:8765/api/groups) | Select-Object peer, display
# pick one, then - the same four calls as for a person
Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/send/text `
  -ContentType "application/json" -Body '{"to":"<peer>","text":"[wxapi] group test"}'
# who is in it, and who runs it:
Invoke-RestMethod "http://127.0.0.1:8765/api/room?peer=<peer>" | Select-Object member_count, owner
```

Media is the same three calls with the room as `to`; the offline rehearsal sends a
group text *and* an image, so the path is not untested when you first use it.

A group message is read by everyone in the room - that is the only reason to be more
cautious here than with one contact. Nothing else differs.

## 6. Stopping

Ctrl-C closes the server. The session is saved, so the next start renews it with
`secautoauth` (no scan). If renewal ever fails it tries a phone push
(`pushloginurl`), and only then a QR.

After a restart the saved session is renewed on the way up - one request, no
scan, no message - so `/api/status` reports `logged_in: true` without a QR. If
that renewal ever fails the server says so and falls through to a phone push,
then to a QR.
