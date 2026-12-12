# 接 Mochi 的 Custom channel / Mochi bridge

Mochi 的「🔌 Custom channel」要的不是一个现成 API，而是一层 **bridge**：它给 Mochi 发
签过名的 JSON，同时把平台上的新消息签名后推给 Mochi 的 callback。`wxapid` 现在自带这层
bridge，所以那四个输入框可以直接填它的地址。

协议原文：`Mochi-ai-chatbot/docs/custom-channel.md`（v1，HMAC-SHA256，双向签名）。

## 一、Railway 上要加的变量

| 变量 | 值 | 说明 |
| --- | --- | --- |
| `WXAPI_MOCHI_SECRET` | 你填在 Mochi 的 Shared secret（≥16 字符） | 双向验签用，建议 `openssl rand -hex 32` |
| `WXAPI_MOCHI_SESSION` | **可选** | 不填就用**最近绑定的那个账号**（在 `/` 扫码即为绑定）。只有同时绑了多个微信号、想固定其中一个时才需要填 |
| `WXAPI_MOCHI_CALLBACK` | `https://<你的 mochi>/webhook/custom/<botId>` | Mochi 页面给的 callback URI，微信新消息推到这里 |
| `WXAPI_MOCHI_NAME` | 可选，默认 `WeChat` | 显示在 Mochi 的 "Live as …" |

只有 `WXAPI_MOCHI_SECRET` 是必需的（≥16 字符）；缺了 bridge 不启用，`/mochi/*` 返回 503 并说明原因。
会话不需要配置：用户在 `/` 页面扫码绑定后，bridge 自动用它回复；配了 `WXAPI_MOCHI_SESSION` 则是固定某个账号。

## 二、Mochi 表单怎么填

| 字段 | 填什么 |
| --- | --- |
| **Name** | `Wechat`（随便，只显示用） |
| **Send message URI** | `https://<你的服务>/mochi/send` |
| **Send image URI** | `https://<你的服务>/mochi/send-image` |
| **Login URI** | `https://<你的服务>/mochi/login` |
| **Shared secret** | `openssl rand -hex 32` 的输出，同时填到 Railway 的 `WXAPI_MOCHI_SECRET` |

保存后 Mochi 会显示 **callback URI**，把它填到 Railway 的 `WXAPI_MOCHI_CALLBACK`，重新部署。

## 三、链路

```
微信群/好友 ──► wxapid sync ──► 签名 POST ──► Mochi callback（bot 生成回复）
     ▲                                              │
     └──── /mochi/send（文本）或 /mochi/send-image ◄─┘
```

- **入站**：每条非自己发出的消息，`forward_to_mochi` 组一个 v1 信封
  （`type/id/chat/sender/text/mentionsBot/timestamp/replyMode`），用 `X-Mochi-Timestamp` +
  `X-Mochi-Signature` 签名后 POST 到 callback。群聊里 `mentionsBot` 只在文本含 `@` 时为 true。
- **出站**：`/mochi/send` 把 `text` 发给 `chat.id`（就是微信的 wxid / `…@chatroom`）；
  `/mochi/send-image` 收 base64 或 URL，落盘后按图片消息发送，发完删除临时文件。
- **登录**：`/mochi/login` 只回 `{"ok":true,"account":{...}}`，不签发 token——每次请求靠签名认证。
- **Ping**：`/mochi/ping` 回 `{"ok":true,"version":1,"bot":"mochi"}`，用来在 Mochi 里点"测试"。

验签失败、时间戳偏差超过 5 分钟都返回 `401`；body 用**原始字节**校验，不要先解析再序列化。

## 四、出问题先看 `GET /v1/mochi`

带上 API key 调一下，它会直接说清楚卡在哪：

```bash
curl -s -H "Authorization: Bearer $KEY" https://<你的服务>/v1/mochi | python3 -m json.tool
```

| 字段 | 含义 |
| --- | --- |
| `enabled` | secret 够长、bridge 已启用 |
| `callback` | Mochi 回调地址（空 = 微信消息根本不会发过去） |
| `session_in_use` | 回复将从哪个会话发出 |
| `last_forward` | 最近一次转发的结果，如 `HTTP 202` / `HTTP 401` / `error: …` |
| `hint` | 直接给出下一步该做什么 |

注意：**从被绑定的那个账号自己发出的消息属于 outgoing，设计上不会转发**（否则 bot 会回自己）。
测试时要用另一个微信号发消息。

## 五、自测

```bash
SECRET=…; TS=$(date +%s)000; BODY='{"type":"ping"}'
SIG="sha256=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')"
curl -s -X POST https://<你的服务>/mochi/ping \
  -H "content-type: application/json" -H "x-mochi-timestamp: $TS" -H "x-mochi-signature: $SIG" \
  -d "$BODY"
# {"bot":"mochi","ok":true,"version":1}
```

## 五、限制

- 只有文本和图片；语音、视频、文件不会转发。
- 只转发**别人发来的**消息（`outgoing=false`），避免 bot 自己回自己的死循环。
- 没有历史回灌：Mochi 只记得从接入那一刻之后推过去的内容。
- 一条微信会话对应 Mochi 的一个 `chat.id`；群聊的 `chat.kind` 是 `group`。
