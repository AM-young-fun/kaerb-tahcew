# 接入文档 / Integration guide

`wxapid` 把一个微信账号变成 HTTP API：调用方先创建“登录会话”，把返回的二维码
给用户扫，绑定成功后就能用同一套 REST + SSE 接口收发消息。

- 服务地址：`https://<你的域名>`（默认端口 `8080`）
- 鉴权：`Authorization: Bearer $WXAPI_API_KEY`（所有 `/v1/*`，除了二维码图片）
- 数据：每个部署一份 SQLite（`WXAPI_DB`），账号、消息、通讯录都在里面

---

## 日志在哪

**只有一条通道：容器的 stdout / stderr。** 不写日志文件、不做轮转，`/data` 里只有
SQLite 和临时媒体 —— 所以日志不会因为卷而被翻出来，也不会自己留档。

- 容器里进程是 **PID 1**（镜像用 `ENTRYPOINT ["/usr/local/bin/wxapid"]` 的 exec 形式），
  平台直接收它的 stdout/stderr；
- Rust 的 `println!/eprintln!` 是**行缓冲**，没有 TTY 也会一行一行刷出来，
  不需要额外加 `stdbuf` 或 `-u`。

### 本地

```bash
docker run --rm -p 8080:8080 -e WXAPI_API_KEY=change-me -v wxapid-data:/data wxapid
docker logs -f <container-id>          # 跟日志
```

### Railway

- **Deploy logs**：构建 + 启动阶段（镜像编译、`wxapid starting: …` 那一行）；
- **Service / Runtime logs**：运行期流量日志（下面的 `[mmtls]`、`webhook` 等）；
- CLI：`railway logs`（`railway logs -d` 看部署阶段）。

**日志是临时的**：服务重启/重新部署后旧日志不保留 ✓。要留档需要在平台侧把 stdout
接出去（Railway 的 log drain / 你自己的采集），容器本身不做这件事 ✓。

### 值得 grep 的几行

| 行 | 含义 |
| --- | --- |
| `wxapid starting: version=… bind=… db=… key=set|unset incoming=…` | 每次启动的第一行。`key=unset` 而 bind 又不是回环，进程会拒绝启动并说明原因 |
| `wxapid listening on http://…` | 端口已绑定，可以打请求了 |
| `[mmtls] ServerHello: key_id=… region=…` | 与微信服务端握手成功 |
| `[mmtls] application NOOP opened` | 会话可用 |
| `empty reply … retrying once` | 载体空回包，正在重试（偶发，转瞬即过） |
| `webhook <url> answered HTTP <n>` / `webhook <url> failed:` | 回调投递结果 |

## 运维与机器人接口（都需要 API key，除了带签名的那四个）

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| POST | `/v1/sessions/{id}/renew` | 走 `secautoauth` 续期，不需要重新扫码。会话失效但密码态还在时用它，而不是重建会话 |
| POST | `/v1/sessions/import` | 把另一个安装产出的 `account.json` 直接采用为已绑定会话（不需要二维码、不需要密码）。body 可以是裸对象，也可以是 `{"account": {...}}` |
| GET | `/v1/mochi` | 机器人桥诊断：是否开启、往哪 POST、上一次转发的结果是什么。回答"@mochi 为什么没回"，不用翻日志 |
| GET | `/v1/proxy` | 在**容器内**同时探测直连与走代理两条出口（`long.weixin.qq.com:80`），把"宿主机能通、容器不能"变成一个数字而不是猜测 |

四个 `/mochi/*` 是给机器人桥用的**签名回调**（不是 API key，走 `mochi_check` 的签名校验）：

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| POST | `/mochi/ping` | 存活探针，回 `{"ok":true,"version":1,"bot":"mochi"}` |
| POST | `/mochi/login` | 机器人登录/拿会话名 |
| POST | `/mochi/send` | 发文本；空文本算成功（沉默的机器人不是错误） |
| POST | `/mochi/send-image` | 发图片，`path` 或 `url` |

## 健康检查

`GET /healthz` 不需要 key，返回服务是否起来、绑在哪儿：它只回答"进程活着"，不代表
任何会话已登录。监控用这个，不要用 `/v1/...`。

```
curl -s http://127.0.0.1:8080/healthz
```

## 1. 部署

三种方式：Docker（`Dockerfile` / `docker-compose.yml`）、PaaS（[RAILWAY.md](RAILWAY.md)）、
自己的 VPS（[VPS.md](VPS.md)，含 Caddy 自动 HTTPS）。

镜像已经在 GitHub 上构建并发布（每次推 `main` 自动更新），可以直接拉：

```bash
docker pull ghcr.io/am-young-fun/kaerb-tahcew:latest       # 也提供 0.1.0 / sha-<commit>
```

或者自己构建：

```bash
docker build -t wxapid .          # 或者在仓库根目录
docker run -d --name wxapid \
  -p 8080:8080 \
  -e WXAPI_API_KEY='换成你的密钥' \
  -e WXAPI_PUBLIC_URL='https://wx-api.example.com' \
  -v wxapid-data:/data \
  wxapid
```

`docker compose up -d` 等价，变量写在 `.env` 里即可（见 `docker-compose.yml`）。

### 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `WXAPI_API_KEY` | 空 | 调用方密钥。**绑定非回环地址时为空会拒绝启动**；空值只允许 `127.0.0.1` |
| `WXAPI_BIND` | `127.0.0.1` | 监听地址，容器里是 `0.0.0.0` |
| `WXAPI_PORT` | `8080` | 监听端口 |
| `WXAPI_DB` | `data/wxapi.db` | SQLite 文件路径 |
| `WXAPI_INCOMING` | `<db 同级>/incoming` | 从 URL 下载的临时媒体落盘处，发送后删除 |
| `WXAPI_VERSION` | `v<crate version>` | 显示在 `/` 右上角和 `/healthz` 里的版本号；镜像构建时由 CI 传入 tag |
| `WXAPI_DEVICE_NAME` | 随机 `<Name>'s MacBookPro` | 手机上显示的设备名，整串原样上报，不再拼会话后缀 |
| `WXAPI_DEVICE_TYPE` | Linux profile | 上报的“设备类型”，改动只影响下一次登录 |
| `WXAPI_PUBLIC_URL` | 空 | 拼 `qr_url` 用，返回给调用方的绝对地址 |
| `WXAPI_PROXY` | 空 | 出口代理 `socks5://[user:pass@]host:port`（不设则读 `ALL_PROXY`）。微信登录、CDN 上传、下载、回调全部走它 |
| `WXAPI_MAX_SESSIONS` | `32` | 同时处于 `pending` 的登录会话上限 |
| `WXAPI_WEBHOOK_URL` | 空 | 新消息回调地址（不设就不回调），body 见 [WEBHOOK.md](WEBHOOK.md) |
| `WXAPI_WEBHOOK_SECRET` | 空 | 设置后回调带 `x-wxapi-signature`（HMAC-SHA256） |
| `WXAPI_MOCHI_SECRET` | 空 | 启用 Mochi custom channel 的 bridge（唯一必填，≥16 字符），见 [MOCHI.md](MOCHI.md) |
| `WXAPI_MOCHI_SESSION` / `_CALLBACK` / `_NAME` | 空 | 可选：固定某个会话 / Mochi 回调地址 / 显示名 |

---

> **最省事的绑定方式**：用浏览器打开服务根路径 `/`，点「开始绑定」，用微信扫码即可。
> 会话 id 会直接显示在页面上（复制到 `WXAPI_MOCHI_SESSION` 之类的地方）。
> 扫码过程中重启/重新部署不会丢：挑战会存在数据库里，进程起来会接着轮询（`resumed N login(s)`）。
>
> 页面调用的两个公开接口是 `POST /public/session` 和 `GET /public/session/{id}`，
> 不需要 API key——session id 本身就是 128 位随机串。

## 2. 绑定流程

```
调用方                          wxapid                       微信服务
  │  POST /v1/sessions            │                              │
  │──────────────────────────────>│  getloginqrcode              │
  │                               │─────────────────────────────>│
  │  {session_id, login_link,     │<─── QR png + link ───────────│
  │   qr_url, status:"pending"}   │                              │
  │<──────────────────────────────│                              │
  │                               │                              │
  │  把 qr_url 嵌进页面给用户扫    │                              │
  │                               │  checkloginqrcode (每 2s)    │
  │  GET /v1/sessions/{id}        │─────────────────────────────>│
  │<── status: scanned/approved ──│                              │
  │                               │  secmanualauth → 凭证        │
  │                               │<─────────────────────────────│
  │  GET /v1/sessions/{id}        │  开始 newsync（8–20s 一轮）   │
  │<── status: bound ─────────────│                              │
  │  GET /v1/sessions/{id}/events │                              │
  │<══ 实时消息（SSE）════════════│                              │
```

1. `POST /v1/sessions` 拿到 `session_id`、`login_link`、`qr_url`。
2. 页面里 `<img src="{qr_url}">`，或者把 `login_link` 生成二维码。
3. 轮询 `GET /v1/sessions/{id}`：`pending` → `scanned` → `approved` → `bound`。
4. `bound` 之后即可调用消息接口；`GET /v1/sessions/{id}/events` 是实时流。

二维码本身约 **3 分钟**就失效（真机实测：服务端回 `-2007` 就换一张），
`login_link` 随之变化，所以要以最近一次查询为准；会话本身有 15 分钟（见下）。
超过 15 分钟未完成，会话变 `expired`，需要重新创建。

---

## 3. 接口

### 3.1 会话

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/v1/sessions` | 创建登录会话，返回二维码信息 |
| GET | `/v1/sessions` | 列出所有会话 |
| GET | `/v1/sessions/{id}` | 会话状态 |
| GET | `/v1/sessions/{id}/qr.png` | 二维码图片（**不需要 key**，供 `<img>` 使用） |
| DELETE | `/v1/sessions/{id}` | 退出登录并删除该会话的数据 |

```bash
KEY=换成你的密钥
BASE=http://127.0.0.1:8080

# 1) 创建
curl -s -X POST $BASE/v1/sessions -H "Authorization: Bearer $KEY"
# {"session_id":"d133…","status":"pending",
#  "login_link":"https://login.weixin.qq.com/l/…",
#  "qr_url":"https://wx-api.example.com/v1/sessions/d133…/qr.png",
#  "expires_in":900}

# 2) 状态
curl -s $BASE/v1/sessions/d133… -H "Authorization: Bearer $KEY"
# {"status":"bound","bound":true,"own_username":"wxid_…","uin":1000000001,…}
```

### 3.2 读

| 方法 | 路径 | 参数 |
| --- | --- | --- |
| GET | `/v1/sessions/{id}/chats` | `?limit=50` |
| GET | `/v1/sessions/{id}/contacts` | `?refresh=true` 重新拉通讯录 |
| GET | `/v1/sessions/{id}/messages` | `?peer=<wxid/群id>&limit=50` |
| POST | `/v1/sessions/{id}/sync` | 立刻同步一轮，返回新增条数 |

```bash
curl -s "$BASE/v1/sessions/$SID/chats" -H "Authorization: Bearer $KEY"
curl -s "$BASE/v1/sessions/$SID/messages?peer=wxid_abc&limit=20" -H "Authorization: Bearer $KEY"
curl -s "$BASE/v1/sessions/$SID/contacts?refresh=true" -H "Authorization: Bearer $KEY"
```

`chats` 的 `display` 优先用备注、其次昵称、最后是 id；`unread` 目前恒为 0
（多租户模式不维护未读状态，需要请自己按 `at` 推）。

### 3.3 发消息

```bash
# 文本
curl -s -X POST $BASE/v1/sessions/$SID/send/text \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"to":"文件传输助手","text":"hello"}'

# 图片：本地路径，或者 URL（服务端下载后再发）
curl -s -X POST $BASE/v1/sessions/$SID/send/image \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"to":"wxid_abc","url":"https://example.com/a.jpg"}'

# 视频（需要时长）
curl -s -X POST $BASE/v1/sessions/$SID/send/video \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"to":"wxid_abc","url":"https://example.com/a.mp4","seconds":8}'

# 语音
curl -s -X POST $BASE/v1/sessions/$SID/send/voice \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"to":"wxid_abc","path":"/data/a.wav","duration_ms":3000}'
```

# 群列表（通讯录里没有的群，会从聊天列表补上）
curl -s -H "x-api-key: $KEY" "$BASE/v1/sessions/$SID/groups"

# 群成员名册：display 就是服务端给的成员昵称
curl -s -H "x-api-key: $KEY" "$BASE/v1/sessions/$SID/room?peer=<群id>@chatroom"

# 文件（附件），和其他发送同一套：path 或 url
curl -s -X POST $BASE/v1/sessions/$SID/send/file \
  -H "x-api-key: $KEY" -H "content-type: application/json" \
  -d '{"to":"张三","path":"notes.txt"}'

- `to`：`wxid_…`、`…@chatroom`，或通讯录里的备注/昵称（服务端解析）。
- `path` / `url` 二选一；`url` 会下载到 `WXAPI_INCOMING`，发完删除，加 `"keep": true` 保留。
- 返回：`{"to":"…","result":{"accepted":true,"server_message_id":"…","message_type":1}}`。
- 只验证上传不发送：`POST /v1/sessions/{id}/probe/image {"url":"…"}`。

> 媒体发送慢在 CDN 上传：一张小图约 1 分钟，1 MB 视频可能接近 10 分钟。调用方超时请给足。

### 3.4 回调（Webhook，可选）

设置 `WXAPI_WEBHOOK_URL` 后，每条新消息都会 POST 到你指定的地址：

```json
{
  "type": "message",
  "session_id": "08f85dd5…",
  "event_id": "3f2b91c7a0d54e81",
  "own_username": "wxid_…",
  "peer": "wxid_abc123",
  "from": "wxid_abc123",
  "outgoing": false,
  "message_type": 1,
  "text": "在吗",
  "at": 1796975639,
  "received_at": 1796975642
}
```

超时 10 秒、2xx 视为成功、失败重试 3 次（间隔 1s/3s）；按 `event_id` 去重即可。
完整的字段说明、验签代码（Python/Node）见 [WEBHOOK.md](WEBHOOK.md)。

### 3.5 监听（SSE）

```
GET /v1/sessions/{id}/events
Authorization: Bearer $KEY
Accept: text/event-stream
```

```bash
curl -N -H "Authorization: Bearer $KEY" $BASE/v1/sessions/$SID/events
```

```
event: ready
data: {"session_id":"d133…","ok":true}

event: message
data: {"type":"message","peer":"wxid_abc","from":"wxid_abc","outgoing":false,
       "message_type":1,"text":"在吗","at":1796975639}
```

- 连上先收一条 `ready`，之后每条新消息一条 `message`。
- 字段与 `/messages` 一致；消费慢被丢掉事件时会收到 `{"type":"lagged"}`，
  用 `/messages?peer=…` 补齐。
- 断线重连即可；事件不保证重放，历史以数据库为准（`/messages`）。
- 同一条消息不会重复入库（库里对 `(会话, 时间, 发送者, 内容)` 建了唯一约束），
  但“至少一次”语义仍需消费方按 `(peer, at, text)` 去重。

---

## 4. 错误

| HTTP | 含义 |
| --- | --- |
| 400 | 参数缺失（`path` 和 `url` 都没给等） |
| 401 | key 缺失或不匹配 |
| 404 | 会话不存在 / 收件人无法解析 |
| 409 | 会话还没 `bound` 就调消息接口 |
| 502 | 上游失败（微信服务、CDN、下载），`{"error":"…"}` 带原文 |

所有错误体：`{"error":"能看懂的说明"}`。

---

## 4.1 出口代理（数据中心 IP 被风控时）

扫码之后如果会话很快变 `expired`，`last_error` 里写着 `credential exchange failed: …`，
通常是微信不接受这台机器的出口 IP（PaaS 的数据中心 IP 很常见）。给进程配一个
SOCKS5 出口即可，协议本身不用改：

```bash
WXAPI_PROXY=socks5://user:pass@proxy.example.com:1080
# 或者 socks5h://… / 裸 host:port；也认 ALL_PROXY
```

生效范围：MMTLS 长/短连接、CDN 媒体上传、URL 下载、webhook 与 Mochi 回调。
启动日志会打印 `egress via SOCKS5 host:port (auth: yes/no)`。

代理链路的每一步（连代理、问候、认证、CONNECT、回包）各有 10–15 秒独立超时，
失败信息会指明是哪一步，例如：

```
connect to proxy host:port (is the proxy up, and is this host's IP allow-listed?) timed out
proxy CONNECT reply for long.weixin.qq.com:80 (does the proxy allow this host and port?) timed out
```

代理需要放通 `*.weixin.qq.com:80` 和 CDN 的 `:443`（CDN 是按 IP 连的，所以代理要允许 IP 目标）。
本地用一个最简 SOCKS5 服务验证过：会话创建时能看到 `CONNECT long.weixin.qq.com 80`、
`CONNECT short.weixin.qq.com 80`，并正常拿到二维码。

## 5. 排查

| 现象 | 先看 |
| --- | --- |
| 启动即退出，提示 `refusing to listen on 0.0.0.0 without WXAPI_API_KEY` | 非回环地址必须给 key；只想本机试就 `WXAPI_BIND=127.0.0.1` |
| `POST /v1/sessions` 返回 502 `unexpected MMTLS header` | 出网被中间设备改写。容器里遇到请检查宿主的代理/VPN/MTU，Linux 上可用 `--network host` 或把 docker0 MTU 调小 |
| `POST /v1/sessions` 返回 502 `unexpected prelogin response policy` | 服务端回了另一个机房/版本，重试；持续出现请记录时间反馈 |
| `status` 一直是 `pending` | 二维码没被扫；`login_link` 每几分钟会换，以最近一次为准 |
| 消息接口 409 `session … is not bound yet` | 该会话还没完成绑定，先轮询 `GET /v1/sessions/{id}` |
| 发送很慢 | CDN 上传慢：小图约 1 分钟、1 MB 视频可能近 10 分钟，调大调用方超时 |

## 6. 运维

- 重启不丢账号：凭证在 SQLite 里，进程起来会自动重连并继续同步。
- 备份：拷 `WXAPI_DB`（连同 `-wal`/`-shm`）即可，里面是登录凭证，等同钥匙。
- 多实例：**不要**让两个进程用同一个 SQLite 文件；一个账号同时只应有一个进程在同步。
- 日志：stdout，建议 `docker logs -f wxapid`。

---

## 6. 安全与合规（务必读）

- 本项目是**第三方客户端**，会以“非常规客户端”的方式登录个人微信，违反微信条款，
  账号存在被限制/封禁的风险。请用小号，或明确告知使用者风险后再接入。
- `WXAPI_API_KEY` 泄露等于你的账号可被任意发消息：放在服务端，不要写进前端。
- `qr_url` 本身就是登录入口（拿到就能抢绑），不要公开、不要长期缓存，绑定完成即失效。
- 建议只在反向代理后面暴露（TLS + IP 白名单 + 速率限制），不要直接把 8080 暴露到公网。
