# TO2

[![ci](https://github.com/WU-HINS/TO2/actions/workflows/ci.yml/badge.svg)](https://github.com/WU-HINS/TO2/actions/workflows/ci.yml)
[![docker:ci](https://github.com/WU-HINS/TO2/actions/workflows/docker-ci.yml/badge.svg)](https://github.com/WU-HINS/TO2/actions/workflows/docker-ci.yml)
[![release](https://github.com/WU-HINS/TO2/actions/workflows/release.yml/badge.svg)](https://github.com/WU-HINS/TO2/actions/workflows/release.yml)
[![ghcr](https://img.shields.io/badge/ghcr.io-wu--hins%2Fto2-blue)](https://github.com/WU-HINS/TO2/pkgs/container/to2)

把「异形 OAuth2」**翻译**成标准 OAuth2 / OIDC 的中间件，让 Logto 能直接接上爱发电这类不标准的 provider。

单二进制、静态编译、无外部依赖、单副本、内存占用约 6–80 MB。

---

## 它做什么

```
浏览器 → Logto → TO2 → 上游 provider → TO2 → Logto → 浏览器
```

- **翻译**：端点、参数名、client 凭据、错误格式，全都按适配器定义转换。
- **透传**：上游签发的令牌**一个字节不改**（不重签、不改 claim、不持久化）。
- **适配**：上游不发令牌时（如爱发电），网关自己发一个不透明句柄，并把资料缓存在内存里。
- **OIDC 封装**：下游要 OIDC 时才额外签一个 ES384 `id_token`，令牌仍是上游那份。

它**不**做：签发令牌、改令牌、存令牌、多副本共享状态、客户端注册表。

---

## 30 秒跑起来

```bash
git clone https://github.com/WU-HINS/TO2.git && cd TO2
cp .env.example .env
sed -i 's#https://logto.example.com/callback/#http://127.0.0.1:3001/callback/#' .env
docker compose up -d
curl -s localhost:8080/healthz
```

看到 `{"ok":true,"providers":{...}}` 就成了。

---

## 部署

### 方式一：Docker Compose（推荐）

`.env.example` 里有全部变量和注释；最小可用只需要一条：

```dotenv
ADAPTER_REDIRECT_PREFIXES=https://logto.example.com
```

然后 `docker compose up -d`。compose 文件已经处理好只读根文件系统、`cap_drop: ALL`、192 MB 内存上限、自探针，以及 `./data` 挂给 refresh 路由索引。

### 方式二：docker run

```bash
docker run -d --name to2 --restart unless-stopped \
  -p 8080:8080 \
  --read-only --tmpfs /tmp:size=16m \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory 192m \
  -v "$PWD/data:/data" \
  -e ADAPTER_REDIRECT_PREFIXES="https://logto.example.com" \
  -e ADAPTER_ISSUER="https://gw.example.com" \
  -e ADAPTER_ROUTE_INDEX="/data/routes.json" \
  ghcr.io/wu-hins/to2:2.2.1
```

### 方式三：裸二进制 / systemd

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=2.2.1" -o to2 .
./to2            # 读环境变量；-version 打印版本，-health 做自检
```

systemd 单元示例见 [docs/DEPLOY.md](docs/DEPLOY.md)。

### 反代（nginx）

网关默认按请求推导 scheme（浏览器 TLS → 反代头 → 配置），所以反代要传 `X-Forwarded-For` 和 `X-Forwarded-Proto`，并设 `ADAPTER_TRUST_PROXY=1`：

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

---

## 接到 Logto

1. Logto 控制台 → **Connectors → Social → OAuth2**；
2. Authorization endpoint：`https://gw.example.com/afdian/authorize`
3. Token endpoint：`https://gw.example.com/token`
4. Userinfo endpoint：`https://gw.example.com/userdata`
5. Client ID / Secret：填**你在爱发电注册的那一对**（网关只转发，不校验）；
6. 开启 token storage 才能拿到并刷新上游 refresh token；
7. Profile map：`id → sub`、`name → name`、`avatar → picture`（其余字段透传）。

> 需要 OIDC 连接器时，给适配器配 `profiles` 并让 Logto 指向对应 profile 的 `https://gw.example.com/{id}/{profile}/.well-known/openid-configuration`。

---

## 配置

### 必填

| 变量 | 说明 |
| --- | --- |
| `ADAPTER_REDIRECT_PREFIXES` | 允许的回调**主机**（scheme + host[:port]，逗号分隔）。只比对主机名，路径不参与校验。不填拒绝启动。 |

### 可选

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `ADAPTER_ISSUER` | 按请求推导 | 公网地址；设置后钉死，不再逐请求判定 |
| `ADAPTER_SCHEME` | `https`（loopback 为 `http`） | 显式声明 scheme，非法值拒绝启动 |
| `ADAPTER_ADDR` | `:8080` | 监听地址 |
| `ADAPTER_TRUST_PROXY` | `0` | 反代后设 `1`，限流键取 `X-Forwarded-For` **最后一段** |
| `ADAPTER_RATE_LIMIT` / `_BURST` | `50` / `100` | 每 IP 令牌桶（`/authorize`、`/token`、`/callback`、`/userinfo`） |
| `ADAPTER_MEMORY_BUDGET_MB` | `128` | 内存预算；超限返回 503，不驱逐在用会话 |
| `ADAPTER_MAINTENANCE_SECONDS` | `30` | 维护调度间隔 |
| `ADAPTER_ROUTE_INDEX` | `oauth2-adapter-routes.json` | refresh 路由索引（只存哈希），空串=仅内存 |
| `ADAPTER_MAPPINGS` | — | 本地覆盖/新增适配器（JSON），平时不用 |
| `ADAPTER_BUNDLED` | `1` | `0` = 不加载内置适配器，只加载 `ADAPTER_MAPPINGS` |

---

## 端点

| 路径 | 用途 |
| --- | --- |
| `GET /` | HTML 总览：各适配器的连接参数、模式、上游 URI 与 TO2 对外 URI |
| `GET /{id}/authorize` | 默认授权入口（等于第一个 profile） |
| `GET /{id}/{profile}/authorize` | 混合模式入口（oauth2 / oidc / oidc-jwt） |
| `GET /{id}/callback` | 上游回调（所有 profile 共享；profile 取自 session；`/{id}/{profile}/callback` 仍作为别名接受） |
| `POST /token` | `authorization_code` 与 `refresh_token`，令牌原样转发 |
| `GET /userdata`（别名 `/userinfo`） | 返回资料；`sub` 由适配器映射，其余透传 |
| `GET /{id}/.well-known/openid-configuration` | 仅 OIDC 模式有意义 |
| `GET /jwks.json` | 仅存在 OIDC 映射时可用，否则 404 |
| `GET /healthz` | 就绪与适配器状态 |

---

## 适配器

内置 **afdian**：`adapters/afdian.json`，编译进二进制，不需要额外配置（`profiles: [oauth2, oidc]`；无令牌上游，profile 随换码返回并由网关代签 `oidc`）。
内置 **digitalplat**：`adapters/digitalplat.json`，对接 DigitalPlat One（`profiles: [oauth2, oidc, oidc-jwt]`，`upstreamOidc` 指向其 issuer/JWKS；授权端点强制 PKCE）。

新增一个 provider：往 `adapters/` 放一个 JSON，重新编译。字段含义见 [docs/DEPLOY.md](docs/DEPLOY.md)。

```json
{
  "my_provider": {
    "authorize": {"url": "https://provider.example/oauth/authorize", "scope": "profile"},
    "token":     {"url": "https://provider.example/oauth/token"},
    "profile":   {"userInfo": {"url": "https://provider.example/api/me"},
                  "fields": {"sub": "id"}},
    "profiles":  ["oauth2", "oidc"],
    "upstreamOidc": {"issuer": "https://provider.example", "jwksUri": "https://provider.example/.well-known/jwks.json", "algorithms": ["RS256"]}
  }
}
```

> 旧版的 `mode` 字段已移除，`profiles` 是唯一的形态开关；不写时默认 `["oauth2"]`。`upstreamOidc` 仅在启用 `oidc-jwt` 时必填（用于 discovery 的 `jwks_uri` / `issuer`）。
```

`authorize.pkce`（默认 `false`）：开启后网关在**发往上游**的授权请求里附加 `code_challenge` + `code_challenge_method=S256`，并在换码时回传对应的 `code_verifier`。用于强制 PKCE 的上游（如 DigitalPlat One）；与下游客户端自带的 PKCE 相互独立，可同时存在。

### 混合模式（`profiles`）

同一适配器可按 URI 暴露多个下游形态，互不影响：

| profile | 下游连接器 | id_token |
| --- | --- | --- |
| `oauth2` | OAuth2 | **移除**（纯 OAuth2 响应，即使上游是 OIDC） |
| `oidc` | OIDC | **网关签发**（上游 OAuth2 = 代签，上游 OIDC = 重签） |
| `oidc-jwt` | OIDC | **上游 id_token 原样透穿**（Logto 的 `jwksUri` 填上游） |

入口（`/{id}` 换成适配器 id，`profile` 为上面的值）：

```
GET /{id}/{profile}/authorize
GET /{id}/callback                                     # 共享回调；profile 存在 session
GET /{id}/{profile}/.well-known/openid-configuration   # 仅 oidc / oidc-jwt 有意义
```

上游只需登记**一个**回调：`https://<gw>/{id}/callback`（profile 由 authorize 写入 connector session）。

`POST /token`、`GET /jwks.json` 仍是共享端点（profile 存在一次性 code 里，refresh 的路由索引也会持久化 profile）。`GET /{id}/authorize` 等于第一个 profile 的快捷入口。

`oidc-jwt` 的 discovery 会写出 **上游自己的** `issuer` 与 `jwks_uri`（来自 `upstreamOidc`），因为 id_token 保留上游签名；`oidc` 的 discovery 写网关的 `/jwks.json`。

令牌响应里**值为 `null` 的顶层可选字段会被剔除**（如 `"refresh_token": null`），避免严格客户端（Logto OIDC 连接器把可选字段当「缺省或字符串」校验，而不是 null）。有值的令牌一个字节都不改。

> 想要 refresh_token 时，把 `offline_access` 加到 **Logto 连接器的 scope**；TO2 的 `authorize.scope` 只是「下游没传 scope 时」的兜底，正常不会生效。

---

## 首页

`GET /` 返回 HTML 总览：顶部是共享端点，然后每个适配器一张卡——上游信息 + 「下游入口」矩阵（profile / 连接器 / id_token / Authorize / Callback / Discovery / JWKS）。无需鉴权，便于部署核对；页面不含任何密钥（client_id/secret 仍由调用方携带）。

> `ADAPTER_BUNDLED=0` 可只加载 `ADAPTER_MAPPINGS` 里的适配器，不加载内置 afdian / digitalplat。

---

## 安全边界（摘要）

- 网关**不做客户端认证**：client_id/secret 原样转发，真正的认证在上游。
- 因此部署前提：**同信任域**（内网/自建）、上游强制校验 secret、反代层限流与失败监控。
- 回调白名单**只比对 scheme + 主机名（含端口）**，路径不参与校验：白名单内主机的任意路径都会被放行；同主机多客户端共享同一份放行范围。多租户请拆实例。
- 下游 PKCE 可选（强制会挡住不带 PKCE 的客户端）；上游 PKCE 由适配器的 `authorize.pkce` 逐提供方开启。
- 完整评审与处置记录见 `docs/REVIEW-*.md`（四轮，已收敛）。

---

## 开发

```bash
go vet ./...
go test -race -count=1 ./...     # 77 个测试
make docker-check                # Dockerfile 结构自检
```

流水线：

| 工作流 | 触发 | 产物 |
| --- | --- | --- |
| `ci.yml` | push(main) / PR | gofmt、vet、test -race、Dockerfile 检查、静态构建 |
| `docker-ci.yml` | push(main) | `ghcr.io/wu-hins/to2-ci:ci` / `:ci-<sha7>`，amd64 + arm64 **原生**构建，保留 7 个版本 |
| `release.yml` | tag `v*` | 四平台二进制 + `SHA256SUMS` + `ghcr.io/wu-hins/to2:vX.Y.Z` / `:vX.Y` / `:latest` + GitHub Release |

---

## 文档

| 文件 | 内容 |
| --- | --- |
| [docs/DEPLOY.md](docs/DEPLOY.md) | 部署细节、systemd、反代、监控 |
| [docs/REVIEW-PROTOCOL.md](docs/REVIEW-PROTOCOL.md) | 协议符合性评审（23 条） |
| [docs/REVIEW-SECURITY.md](docs/REVIEW-SECURITY.md) | 安全评审（15 条） |
| [docs/REVIEW-SECURITY-2.md](docs/REVIEW-SECURITY-2.md) | 安全二轮（16 条） |
| [docs/REVIEW-ROUND3.md](docs/REVIEW-ROUND3.md) | 对抗复核 |
| [docs/REVIEW-ROUND4.md](docs/REVIEW-ROUND4.md) | 收敛确认 |
| [env.example](env.example) | 环境变量清单 |
