# 部署到自己的 VPS / Self-hosted VPS

一台有公网 IP 的 Linux（1 vCPU / 1 GB 就够），用仓库里的 `deploy/vps/` 三件套：
`docker-compose.yml` + `Caddyfile` + `.env.example`。Caddy 自动申请 HTTPS 证书，
所以只需要一个域名 A 记录指到这台机器。

## 三步

```bash
# 1) 域名 A 记录指向 VPS，确认解析生效
dig +short wxapi.example.com

# 2) 拿部署文件（整仓库或只拷 deploy/vps 都行）
git clone https://github.com/AM-young-fun/kaerb-tahcew.git
cd kaerb-tahcew/deploy/vps

# 3) 配置并启动
cp .env.example .env
$EDITOR .env                 # 至少改 WXAPI_DOMAIN 和 WXAPI_API_KEY
docker compose up -d
docker compose logs -f wxapid
```

首次启动会拉镜像（约 35 MB 压缩）。看到

```
wxapid listening on http://0.0.0.0:8080
```

就绪。然后：

```bash
curl https://wxapi.example.com/healthz
# {"ok":true,"service":"wxapid","version":"v0.7.0"}
```

## 绑定

浏览器打开 `https://wxapi.example.com/`，点「开始绑定」、微信扫码、手机确认，
页面会显示「绑定成功」和会话 id。数据在 `wxapid-data` 卷里（`/data/wxapi.db`），
容器重启/升级都不丢。

## 升级

```bash
docker compose pull
docker compose up -d
```

`restart: unless-stopped` 已经配好，机器重启后两个容器会自动起来。

## 这个 VPS 的 IP 会被微信拦吗

会的话症状很明确：扫码后会话**几分钟内变 `expired`**，`GET /v1/sessions/{id}` 的
`last_error` 写着 `credential exchange failed: …`。机房 IP 与家宽的差别就在这里。

三种处理，按顺序试：

1. 换机房/地区（香港、新加坡比欧美命中率高）；
2. 在 `.env` 里填 `WXAPI_PROXY=socks5://user:pass@host:port`，让出口走住宅代理；
3. 最后才考虑把服务搬回家宽（树莓派 + Cloudflare Tunnel）。

同一个 VPS 上也可以顺手跑一个 SOCKS5（`ssh -D`、`3proxy`、`dante`），但那还是这台机器的
IP，对风控没有帮助——除非 VPS 本身是家宽。

## 反代已经在 Caddy 里配好

- 自动 HTTPS + HTTP/2；
- `flush_interval -1` 和无限 read timeout，保证 `/v1/sessions/{id}/events` 这条 SSE 不被缓冲、不被掐断；
- `/` 的二维码页面、`/mochi/*`（签名校验）、`/v1/*`（API key）都直接透传，没有额外规则要写。

用自己的 nginx 也行，关键是：

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_buffering off;          # SSE
    proxy_read_timeout 1h;
    proxy_set_header Host $host;
}
```

## 端口和防火墙

- 只需要放通 **80 / 443**（Caddy）。wxapid 的 8080 只在 docker 网络里，不对外。
- 如果 80/443 被别的服务占了，把 caddy 的 `ports` 改掉，或者把这段反代塞进你现有的 nginx。
