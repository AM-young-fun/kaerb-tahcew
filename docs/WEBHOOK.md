# Webhook 回调文档 / Webhook payload reference

`wxapid` 收到新消息时，除了通过 `GET /v1/sessions/{id}/events`（SSE）推给前端，
还可以 **POST 到你指定的地址**——适合服务器之间对接，不用维持长连接。

```
微信 ──► wxapid sync ──► 入库 + SSE 广播 + POST 到 WXAPI_WEBHOOK_URL
```

---

## 1. 配置

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `WXAPI_WEBHOOK_URL` | 否 | 回调地址，`http(s)://…`。不设则不回调 |
| `WXAPI_WEBHOOK_SECRET` | 否 | 设置后每个请求带 `x-wxapi-signature`（HMAC-SHA256），强烈建议设置 |

```bash
docker run -d -p 8080:8080 \
  -e WXAPI_API_KEY='…' \
  -e WXAPI_WEBHOOK_URL='https://your-app.example.com/wx/hook' \
  -e WXAPI_WEBHOOK_SECRET='一个只有你我知道的随机串' \
  -v wxapid-data:/data wxapid
```

---

## 2. 请求

```
POST {WXAPI_WEBHOOK_URL}
content-type: application/json
user-agent: wxapid-webhook/1
x-wxapi-signature: sha256=<hex>        # 仅在设置了 WXAPI_WEBHOOK_SECRET 时
```

- 超时 **10 秒**；返回 **2xx** 视为成功，其它状态码或连接失败会重试。
- 重试 **最多 3 次**（间隔 1s、3s），仍失败则放弃并在服务端 stdout 打日志。
- 回调在后台任务里发送，**不会阻塞同步循环**；接收端慢只会影响它自己的投递。

---

## 3. Body

一条消息一个 POST（不批量，也不补发历史）。

```json
{
  "type": "message",
  "session_id": "08f85dd5a7ae1b63d95473f9045f7206",
  "event_id": "3f2b91c7a0d54e81",
  "own_username": "wxid_test_contact",
  "peer": "wxid_abc123",
  "from": "wxid_abc123",
  "outgoing": false,
  "message_type": 1,
  "text": "在吗",
  "at": 1796975639,
  "received_at": 1796975642
}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `type` | string | 固定 `"message"`，便于以后扩展事件类型 |
| `session_id` | string | 哪个绑定会话（对应创建登录时拿到的 id） |
| `event_id` | string | 16 位十六进制，同一条消息稳定不变，**用它去重** |
| `own_username` | string | 该会话自己的 wxid |
| `peer` | string | 会话 id：单聊是对方 wxid，群聊是 `…@chatroom` |
| `from` | string | 这条消息的发送者 wxid（群里是具体成员） |
| `outgoing` | bool | `true` = 本账号发出的（自己的手机/本服务），`false` = 别人发来的 |
| `message_type` | int | 1 文本、3 图片、34 语音、43 视频、49 链接/卡片…，与协议一致 |
| `text` | string | 文本内容；非文本是占位描述（如 `[图片]`） |
| `at` | int | 消息时间（Unix 秒，服务端时间） |
| `received_at` | int | 本服务收到并落库的时间（Unix 秒） |

> 需要媒体文件本身？当前 webhook 只带文本占位，媒体可以去 `/v1/sessions/{id}/messages`
> 拿同一条记录，或自己接 CDN 拉取。

---

## 4. 验签

签名 = `HMAC-SHA256(WXAPI_WEBHOOK_SECRET, 原始 body 字节)`，十六进制，放在
`x-wxapi-signature: sha256=<hex>`。**用原始字节验签**，不要先 `JSON.parse` 再序列化。

Python：

```python
import hmac, hashlib

def verify(secret: str, body: bytes, header: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header or "")
```

Node：

```js
const crypto = require("crypto");
function verify(secret, rawBody, header) {
  const expected = "sha256=" + crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(header || ""));
}
```

---

## 5. 接收端要注意的

1. **幂等**：按 `event_id` 去重；重试和重启都可能让同一条被投递多次。
2. **顺序**：不保证严格顺序（同步是并发的），需要顺序就按 `at` 排序。
3. **快速返回**：先 200 再把活扔进队列，别在回调里做重活（超时 10s）。
4. **只处理 `outgoing: false`** 如果只想响应别人发来的消息。
5. **HTTPS + 验签**：回调地址可能暴露在外网，务必开启 `WXAPI_WEBHOOK_SECRET`。
6. 换地址改 env 重启即可；服务重启后会从 SQLite 的游标继续，不会重放旧消息
   （除非消息确实还没同步过）。

---

## 6. 和 SSE 怎么选

| | Webhook | SSE (`/events`) |
| --- | --- | --- |
| 适合 | 服务器到服务器、后端处理 | 前端页面、调试 |
| 连接 | 不需要 | 长连接 |
| 重试 | 服务端重试 3 次 | 断线重连，自己补历史 |
| 鉴权 | `x-wxapi-signature` | `Authorization: Bearer` |

两者可以同时开，body 结构完全一致。
