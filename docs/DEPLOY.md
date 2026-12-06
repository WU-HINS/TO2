# 部署与运维

## 1. 运行

```bash
# 唯一必填
export ADAPTER_REDIRECT_PREFIXES="https://logto.example.com/callback/"

# 可选
export ADAPTER_ADDR=":8080"
export ADAPTER_ISSUER="https://gw.example.com"
```

client_id / client_secret 由调用方携带，中间件只转发，不保存。

OIDC 封装用的 ES384 密钥在进程内生成（kid 每次不同），不落盘：重启后旧 id_token 失效，客户端会重新拉 JWKS。**多副本会各签各的**，需要粘性会话或干脆只跑单副本。

启动日志会打印注册与已启动的映射；缺上游密钥的映射只注册不启动，`/{id}/authorize` 返回 503。

## 2. systemd

```ini
[Unit]
Description=oauth2-adapter
After=network.target

[Service]
EnvironmentFile=/etc/oauth2-adapter/env
ExecStart=/usr/local/bin/oauth2adapter
Restart=always
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=

[Install]
WantedBy=multi-user.target
```

`EnvironmentFile` 不认 `export`；把变量写成 `KEY=value`。

## 3. nginx

```nginx
server {
    listen 443 ssl http2;
    server_name gw.example.com;

    client_max_body_size 8k;

    # 必须传 XFF，否则限流键退化为代理 IP（全站共享一个桶）
    # 用 replace 语义最安全；若保留 _add_（追加），网关会取最后一段（我们代理追加的真实 IP）
    proxy_set_header X-Forwarded-For $remote_addr;

    location = /token      { proxy_pass http://127.0.0.1:8080; }
    location = /userinfo   { proxy_pass http://127.0.0.1:8080; }
    location = /healthz    { proxy_pass http://127.0.0.1:8080; }
    location ~ ^/[a-z0-9_-]+/(authorize|callback|\.well-known/openid-configuration)$ {
        proxy_pass http://127.0.0.1:8080;
    }
    location / { return 444; }
}
```

## 3.5 安全相关默认值

- 每 IP 令牌桶：`ADAPTER_RATE_LIMIT=50`、`ADAPTER_RATE_BURST=100`（/authorize、/token、/callback、/userinfo、/userdata 共用一个桶）；
- refresh 路由索引 `ADAPTER_ROUTE_INDEX`：只写「哈希 → 适配器 id」，0600，重启后刷新仍可用；请放在持久卷上；
- 内存预算 `ADAPTER_MEMORY_BUDGET_MB=128`：所有内存状态共用一个字节预算，满了返 503，不踢在用会话；
- 维护调度：每 `ADAPTER_MAINTENANCE_SECONDS`（默认 30）回收过期项；用量 >75% 时 Trim 到 50%；运行时 `GOMEMLIMIT` 自动设为预算 ×1.5、`GOGC=50`；
- 容器建议：`docker run --memory=192m` 且 `GOMEMLIMIT=192MiB`，应用预算保持 128 MiB 留出运行时余量；
- 参数长度上限 2048（state/code/client_id/redirect_uri/scope/code_challenge/code_verifier/refresh_token）；
- 不跟随上游重定向（307 不会带着 client_secret 重放）；
- 响应头：nosniff / no-referrer / X-Frame-Options: DENY；
- panic 由中间件兜住，返回 500 而不是断开连接；
- 反代后面请设 `ADAPTER_TRUST_PROXY=1`，并让反代**覆盖** `X-Forwarded-For`（`$remote_addr`）。
  网关取 XFF 最后一段：`$proxy_add_x_forwarded_for` 也能工作（我们代理追加的真实 IP 在末尾），
  但**直接暴露公网时不要开这个开关**，否则客户端可伪造。

## 3.6 回调地址的 scheme

网关**自己按顺序判定 scheme**（每请求现算，不盲信代理头）：

1. 浏览器 ↔ 网关能看见 TLS（`r.TLS != nil`）→ 用 `https`；
2. 否则用反代传的 `X-Forwarded-Proto`（只认 `http`/`https`）；
3. 再否则用 `ADAPTER_SCHEME`，最后默认 `https`（loopback 用 `http`）。

`ADAPTER_ISSUER` 显式设置时直接钉死，不再逐请求判定。
- 上游收到的 `redirect_uri`、discovery 的 `issuer`、id_token 的 `iss` 都基于这个值；
- 生产务必显式设 `ADAPTER_ISSUER=https://你的域名`，避免从监听地址推导出 `https://0.0.0.0:8080` 这种占位值。

## 3.7 Compose 与探针

最小编排见根目录 `docker-compose.yml`：只读根文件系统、`cap_drop: ALL`、192 MB 内存上限、`./data` 挂载路由索引。

镜像基于 distroless，没有 shell，所以健康检查用二进制自带的自检：

```yaml
healthcheck:
  test: ["CMD", "/usr/local/bin/oauth2-adapter", "-health"]
```

`-health` 会按 `ADAPTER_ADDR` 请求本机 `/healthz`，200 退出 0，否则退出 1。
`-version` 打印构建时注入的版本（`-X main.version=...`）。

## 4. 观测

- `/healthz`：`providers.registered` / `providers.started` / 每个 id 的状态。
- 启动日志四行：registered / started / not started / listening。
- 建议告警：started 数量下降；`/token` 5xx 增长；上游超时。

## 5. 已知限制

- 上游令牌原样转发，**网关不签名、不发 id_token**；下游要用 `oauth2` 连接器 + `profileMap`。
- 网关只保存「会话 / code / access_token→路由」三类内存状态，重启后 userinfo 路由丢失（用户重登即可）。
- 等于单副本：多副本需要粘性会话（内存状态不共享）。
- 没有撤销、没有令牌持久化、没有 PKCE 的 plain 模式。
- 上游必须提供 access_token 与 userinfo；不提供令牌的提供方不支持。