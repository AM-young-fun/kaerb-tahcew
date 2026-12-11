# 验收步骤 / Verification walkthrough

按顺序做，每步都只看一个东西。**在你说"文本通了"之前不碰群。**

`to` 字段可以写 wxid、写 `xxx@chatroom`，也可以直接写备注/昵称（会在通讯录里解析）。

服务默认 `http://127.0.0.1:8765`。下面 PowerShell 用 `Invoke-RestMethod`，curl 等价。

---

## 0. 扫码登录

```powershell
# 拿当前链接和二维码（换新会导致链接变化，以这个为准）
Invoke-RestMethod http://127.0.0.1:8765/api/status | Select-Object login_link, logged_in
Invoke-WebRequest http://127.0.0.1:8765/api/qr -OutFile login-qr.png
```

二维码每 110 秒自动换新。扫码后在手机上确认，然后看日志/控制台：

```
登录服务要求切换机房 / redirecting to sglong.wechat.com + sgshort.wechat.com
登录成功: uin=... 账号=...
-- 只读自检 / read-only self check --
通讯录身份: N 个
联系人明细: N 个
名为“张三”的条目: n        <- 这个必须 >= 1
同步消息: N 条
-- 自检结束 / self check done --
```

**自检不发任何消息**，只是拉通讯录 + 同步。如果这里数字是 0 或报错，先别往下走。

```powershell
Invoke-RestMethod http://127.0.0.1:8765/api/status
# 期望 logged_in = true, own_username 有值
```

---

## 1. 联系人列表

```powershell
(Invoke-RestMethod "http://127.0.0.1:8765/api/contacts").Count
Invoke-RestMethod "http://127.0.0.1:8765/api/contacts" |
  Where-Object { $_.display -like "*张三*" } | Format-List
```

记录下 `username`（`wxid_...`），后面直接用它最稳。

---

## 2. 聊天列表（含新消息情况）

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/sync
Invoke-RestMethod http://127.0.0.1:8765/api/chats | ConvertTo-Json -Depth 4
```

`chats` 里每条含 `peer / display / unread / last_text / last_at / is_group`。
后台每 8 秒自己同步一次（失败退回 20 秒），这个接口是手动催一次。

---

## 3. 给张三发文本（第一条真实消息）

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/send/text `
  -ContentType "application/json" `
  -Body '{"to":"张三","text":"[wxapi] hello from the native protocol"}'
```

期望返回里有 `receipt.accepted = true` 且 `receipt.server_message_id` 非空。
**收到就说明文本链路全通了。** 到这一步为止你只被人看到发了一条。

---

## 3.5 先用 probe 验证 CDN 上传（不发消息）

登录后自检里**已经自动跑过一次**这一条；下面是需要手动复核时用。

图片/视频要先上传到 CDN，这一步最容易出问题。**probe 只上传、不提交消息**，
所以可以放心先跑，验证完再真发：

`powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/probe/image 
  -ContentType application/json 
  -Body '{"path":"C:\\path\\to\\a.jpg","to":"张三"}'
`

期望返回里有 
eport.uploaded = true、非空的 ile_id / 	humb_file_id、
endpoints 是公网 IPv4。到这一步 CDN 链路就是通的，真发只剩一个 CGI。

语音**不走 CDN**（uploadvoice 把 SILK 分片内联在请求里），所以语音没有 probe，
只能真发。

---

## 4. 图片 / 视频 / 语音

图片（jpg/png 任意，缩略图会自动生成）：

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/send/image `
  -ContentType "application/json" `
  -Body '{"to":"张三","path":"C:\\path\\to\\a.jpg"}'
```

视频（`seconds` 是上报的播放时长，必须 > 0；MP4 原样上传，不转码。**强烈建议带 `thumb`**：
一张 JPEG 缩略图。不带的话消息能发出去，但对方气泡里是**黑屏**——我们从 MP4 里抽不出帧，
只能退回一张全黑图（现在会明确警告））：

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/send/video `
  -ContentType "application/json" `
  -Body '{"to":"张三","path":"C:\\path\\to\\a.mp4","seconds":3}'
```

语音（**必须 16 kHz 单声道 16-bit WAV**，会本地编码成 SILK）：

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/send/voice `
  -ContentType "application/json" `
  -Body '{"to":"张三","path":"C:\\path\\to\\v.wav","duration_ms":3000}'
```

失败会返回 502 + 具体原因（`uploadmsgimg returned -N` / `CDN retcode N` / `all CDN endpoints failed`），
把这行发我就能定位。

---

## 5. 只有文本、图片、视频、语音都通了，才去群

先看群里有什么：

`powershell
Invoke-RestMethod http://127.0.0.1:8765/api/groups
Invoke-RestMethod "http://127.0.0.1:8765/api/room?peer=<群id>@chatroom"   # 成员名册
Invoke-RestMethod "http://127.0.0.1:8765/api/messages?peer=<群id>@chatroom&limit=20"
`

```powershell
Invoke-RestMethod http://127.0.0.1:8765/api/chats |
  Where-Object { $_.is_group } | Format-List peer, display, unread

Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/send/text `
  -ContentType "application/json" `
  -Body '{"to":"<群id>@chatroom","text":"[wxapi] group test"}'
```

请求形态和单聊**完全一样**，只有 `to` 变成 `@chatroom`，CDN 的 `touser` 会跟着变。

---

## 频率与风险

| 项 | 行为 |
| --- | --- |
| 握手 | 缓存约 50 分钟，不是每次调用都握手 |
| 后台同步 | 8 秒一页；失败退避到 20 秒 |
| 发送 | 提交后不自动重发（避免重复消息） |
| 二维码换取 | 只在扫码后发生一次 |
| 账号影响 | 只有扫码换凭证那一步会影响账号；请求二维码本身无副作用 |

失败重试安全：文本/图片/视频/语音的提交是"发一次就是一条"，
真发失败了再手动发一次即可（`newsendmsg` 的 `client_message_id` 只是调度用哈希，
不保证服务端去重）。
