# 部署到 Railway / Railway deployment

服务是**有状态**的（SQLite 里存着微信登录凭证），所以 Railway 上有两件事必须做对：
**挂一个 Volume 到 `/data`**，以及**只跑一个实例**。

仓库根目录已经有 `Dockerfile` 和 `railway.json`（`DOCKERFILE` builder、healthcheck
`/healthz`、失败重启），不需要再写构建配置。

## 一、Dashboard 方式（推荐）

1. **New Project → Deploy from GitHub repo**，选 `AM-young-fun/kaerb-tahcew`。
   Railway 会自动识别 `railway.json` 里的 Dockerfile 构建。
2. **Variables** 里加：

   | 变量 | 值 | 说明 |
   | --- | --- | --- |
   | `WXAPI_API_KEY` | 一串随机串 | **必填**，容器绑 0.0.0.0，没它服务拒绝启动 |
   | `WXAPI_DB` | `/data/wxapi.db` | 指向卷 |
   | `WXAPI_INCOMING` | `/data/incoming` | URL 下载的临时媒体 |
   | `WXAPI_PUBLIC_URL` | `https://<你的域名>` | 也可留空：代码会读 Railway 注入的 `RAILWAY_PUBLIC_DOMAIN` 自动拼 |
   | `WXAPI_WEBHOOK_URL` | 可选 | 新消息回调地址 |
   | `WXAPI_WEBHOOK_SECRET` | 可选 | 回调签名密钥 |

   `PORT` 不用管：服务读 `WXAPI_PORT`，没有再读 Railway 注入的 `PORT`。
3. **Volume**：服务页 → Volumes → New Volume，**Mount path 填 `/data`**。
   不挂卷的话每次重新部署都会丢 `wxapi.db`，等于要用户重新扫码绑定。
4. **Settings → Networking → Generate Domain**（SSE 和二维码地址都需要公网域名）。
5. **Region** 选 **Southeast Asia (Singapore)**——离微信的接入点最近，握手和上传都快。
6. 部署完成后：

   ```bash
   curl -s https://<domain>/healthz
   # {"ok":true,"service":"wxapid"}
   ```

## 二、CLI 方式

```bash
npm i -g @railway/cli
railway login
railway init                       # 关联/新建项目
railway up                         # 按 Dockerfile 构建部署

railway variables --set WXAPI_API_KEY=$(openssl rand -hex 24)
railway variables --set WXAPI_DB=/data/wxapi.db
railway variables --set WXAPI_INCOMING=/data/incoming

# 卷和域名在 dashboard 里点更快；CLI 里 volume 需要在服务上下文操作
railway domain                     # 生成公网域名
```

拿到域名后把 `WXAPI_PUBLIC_URL` 设成 `https://<domain>`（不设也能用，只是返回的
`qr_url` 是相对路径）。

## 三、注意

- **只能 1 个 replica**。SQLite 单文件 + 一个微信号只允许一个进程在同步；开多副本会互相踩。
- **首次构建慢**：Railway 上编译 Rust 大约 8–12 分钟（依赖要先编一遍）。之后有层缓存。
  等 GHCR 镜像发出来后，也可以改成直接拉预构建镜像，跳过编译。
- **出网**：容器要连 `long.weixin.qq.com` / `short.weixin.qq.com` / 腾讯 CDN。
  Railway 是正常 Linux 网络，不像 Docker Desktop for Mac 那样有额外的虚拟网卡层
  （本机容器里那次 `unexpected MMTLS header` 就是那个原因）。
- **内存**：256–512 MB 够用；镜像 160 MB。
- **SSE**：`GET /v1/sessions/{id}/events` 是长连接，靠每 15 秒的 keep-alive 保活；
  客户端断线重连即可，历史用 `/messages` 补。
- **数据备份**：卷里 `wxapi.db` 就是全部（含凭证），要备份就下载这个文件。
- **域名/HTTPS**：Railway 自动给证书；`WXAPI_PUBLIC_URL` 必须写 `https://`。
