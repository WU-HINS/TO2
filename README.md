# TO2 · oauth2-adapter

[![ci](https://github.com/WU-HINS/TO2/actions/workflows/ci.yml/badge.svg)](https://github.com/WU-HINS/TO2/actions/workflows/ci.yml)
[![docker:ci](https://github.com/WU-HINS/TO2/actions/workflows/docker-ci.yml/badge.svg)](https://github.com/WU-HINS/TO2/actions/workflows/docker-ci.yml)
[![release](https://github.com/WU-HINS/TO2/actions/workflows/release.yml/badge.svg)](https://github.com/WU-HINS/TO2/actions/workflows/release.yml)


把「异形 OAuth2」**翻译**成标准 OAuth2 的中间件。

**只翻译协议，不碰令牌**：上游的 `access_token` / `refresh_token` / `id_token`（含它的 iss/aud/sub）
原样转发；网关不签发、不签名、不改写任何 claim，也不持久化令牌。

## 它做什么 / 不做什么

| 翻译（允许） | 不碰（禁止） |
| --- | --- |
| 端点路径、参数名 | 重签 id_token |
| 客户端凭据：下游 id/key → 上游 id/key | 改写 iss / aud / sub |
| 错误码与错误体 | 注入或映射 claim |
| `redirect_uri` 白名单、state 校验 | 改写 scope、追加字段 |
| PKCE（S256）校验 | 存储 / 轮换令牌 |

网关自己只保留两类短命状态（内存，10 分钟内）：授权会话、一次性 code（含对应的上游 code）。

## 两种输出形态（由映射的 `mode` 决定）

| 下游要什么 | `mode` | 网关做什么 |
| --- | --- | --- |
| **OAuth2**（Logto `oauth2` 连接器） | `translate`（默认） | 翻译协议；令牌原样转发，不改一字节 |
| **OIDC**（Logto `oidc` 连接器） | `oidc` | **重新封装**：保留上游令牌，另加一个网关签名的 `id_token`（ES256），并暴露 `/jwks.json` |

```json
{ "mode": "oidc",
  "profile": {"userInfo": {"url": "…"}, "fields": {"sub": "id", "name": "username"}} }
```

- OIDC 模式用**进程内临时密钥**：每次启动生成 **EC P-384（ES384）**，不落盘；`kid` 每次也不同，客户端会因此重新拉 JWKS，不会卡在旧缓存。重启后旧 id_token 失效（本来也只用于登录那一刻）。
- 没有任何 `mode=oidc` 映射时，`/jwks.json` 直接 404，discovery 里也不会出现 `jwks_uri`。
- 两种模式共用同一套「B 端数据 → A 端形状」的运行时重组（`profile.fields`）。

## 两种适配形态（由映射自己定义）

| 上游情况 | `profile` 写法 | 网关行为 |
| --- | --- | --- |
| **发令牌、有 userinfo**（标准 OAuth2） | `"source": "userinfo"`（默认） | 令牌原样透传；`/userinfo` 代理上游 |
| **不发令牌，profile 随换码返回**（如爱发电） | `"source": "token", "path": "data", "cacheTtlSeconds": 600` | 网关发一个**随机串**当 access_token，把 `path` 指向的对象放内存；`/userinfo` 原样吐出。不签名、不造 claim、不落盘 |

后者就是"适配器自己定义"的那部分：只补 OAuth2 的**形状**，不改**内容**。

**数据面：只映射 `sub`，其余一律透传。**

适配器（映射）负责把 B 端数据洗干净，并按 `profile.fields.sub` 映射出 `sub`；其它字段原样交给中间件：

```json
"fields": {"sub": "user_id"}
```

- `translate` 模式：`/userdata`（别名 `/userinfo`）返回 `{...B 端字段原样, "sub": "..."}`；
- `oidc` 模式：同样的对象作为 id_token 的 claims，再补 `iss/aud/iat/exp/nonce`。

`sub` **必须显式声明**，程序不做任何猜测：

- 声明缺失（没写 `profile.fields.sub`）→ **拒绝启动**；
- 运行时数据里找不到声明的字段 → **直接失败**（502），不回退到别的字段，也不原样透传。

适配器清理数据面时一定拿着数据，所以字段名写清楚即可；写错就是配置错误，早失败比晚错好。

```json
"profile": {"source": "token", "path": "data", "cacheTtlSeconds": 600}
```

## 路由

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/{id}/authorize` | 302 到上游，参数已按映射翻译 |
| GET | `/{id}/callback` | 上游回调；校验 state 后 302 回客户端 |
| POST | `/token` | 转发 authorization_code 与 refresh_token，响应原样返回 |
| GET | `/userinfo` | 用上游令牌代理上游 userinfo |
| GET | `/{id}/.well-known/openid-configuration` | 端点是我们的，令牌是上游的（无 jwks_uri） |
| GET | `/healthz` | 注册/启动状态 |

`id` 约束 `^[a-z0-9][a-z0-9_-]{1,63}$`，同时是上游密钥的变量名后缀（`ADAPTER_SECRET_<ID>`）。

## 环境变量

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `ADAPTER_REDIRECT_PREFIXES` | ✅ | 唯一必填项：允许的回调 URI 前缀（逗号分隔） |
| `ADAPTER_ISSUER` / `ADAPTER_ADDR` | | 公网地址与监听地址。issuer 不填时按**每请求**判定 scheme/host（见下） |
| `ADAPTER_SCHEME` | | 显式声明 `http`/`https`，作为**最后的兜底**（见判定顺序）；非法值拒绝启动 |

**回调地址怎么定**（`ADAPTER_ISSUER` 未设时，每个请求现算）：

1. 浏览器到网关这一段能看见 TLS（`r.TLS`）→ 用它；
2. 看不见（反代终结 TLS）→ 回退到反代传的 `X-Forwarded-Proto`；
3. 还没有 → `ADAPTER_SCHEME`，再没有就默认 `https`（loopback 用 `http`）。

`ADAPTER_ISSUER` 一旦显式设置就**直接钉死**，不再逐请求判定。
| `ADAPTER_MAPPINGS` | | 仅本地覆盖/新增适配器；内置适配器随二进制发布 |
| `ADAPTER_RATE_LIMIT` / `_BURST` | | 每 IP 的令牌桶（默认 50/s、突发 100），对 `/authorize`、`/token`、`/callback` 生效 |
| `ADAPTER_TRUST_PROXY` | | 反代后设 `1`，限流按键改用 `X-Forwarded-For` 的**最后一段** |
| `ADAPTER_MEMORY_BUDGET_MB` | | 内存预算，默认 **128**；超限只回收过期项，仍不够就返回 503（不驱逐在用会话） |
| `ADAPTER_ROUTE_INDEX` | | refresh 令牌的「哈希 → 路由」索引（默认 `oauth2-adapter-routes.json`，0600；空串 = 只存内存） |

**client_id / client_secret 不由中间件持有**：调用方（A 端）把自己在上游注册的那对凭据带上来，
中间件原样转给上游。中间件只校验回调 URI 白名单、state、PKCE 和一次性 code。

## 适配器随二进制发布

`adapters/*.json` 编译进二进制（`go:embed`），部署时不需要写映射：

- 内置：`afdian`（`profile.source=token`，sub 来自 `data.user_id`）；
- 启用靠环境变量：`AFDIAN_CLIENT_ID` / `AFDIAN_CLIENT_SECRET` 填了即启动，没填就是"已注册未启动"；
- 想加新适配器：往 `adapters/` 丢一个 JSON 重新编译，或用 `ADAPTER_MAPPINGS` 临时覆盖（同 id 覆盖内置）。

## 映射示例（覆盖内置时用）

```json
{
  "tr_1": {
    "client":    {"id": "upstream-client-id"},
    "authorize": {"url": "https://up.example.com/oauth/authorize", "scope": "profile"},
    "token":     {"url": "https://up.example.com/oauth/token", "clientAuth": "body"},
    "profile":   {"userInfo": {"url": "https://up.example.com/api/me"}}
  }
}
```

- `clientAuth`: `body`（默认）或 `basic`；
- 参数名可改：`clientIdField` / `codeField` / `redirectUriField` / `refreshTokenField`；
- `authorize.extra` 追加静态参数。

## 接到 Logto

用 `oauth2` 连接器（不是 `oidc`：网关不签 id_token）：

```json
{
  "connectorId": "oauth2",
  "config": {
    "authorizationEndpoint": "https://gw.example.com/tr_1/authorize",
    "tokenEndpoint": "https://gw.example.com/token",
    "userInfoEndpoint": "https://gw.example.com/userinfo",
    "clientId": "logto",
    "clientSecret": "<ADAPTER_CLIENT_SECRET>",
    "tokenEndpointResponseType": "json",
    "scope": "profile",
    "profileMap": {"id": "id", "name": "username", "avatar": "avatar"}
  }
}
```

`profileMap` 写在 Logto 侧 —— 身份语义由下游决定，网关不做字段映射。

## 边界

- **没有令牌的上游**走 `profile.source=token`：网关发的是内存里的不透明句柄（不是签名的 JWT），过期或重启即失效，用户需重登。
- **路由表在内存**：透传的令牌只记「属于哪个映射」，重启后路由丢失（上游令牌本身仍有效）；不透明句柄重启即失效。
- **内存预算 128 MiB + 自维护调度**：会话/code/路由/缓存共用一个字节预算；后台每 30 秒回收过期状态，用量超过 75% 就 Trim 到 50%；同时把 Go 的 `GOMEMLIMIT` 设到预算的 1.5 倍、`GOGC=50`。超预算仍会返回 503，不驱逐在用会话。
- **刷新不轮换、不存储**：refresh_token 直接转给上游；网关只记住它属于哪个映射。
- PKCE 只支持 `S256`；`plain` 拒绝。
- 不做 `/revoke` / `/introspect` / `/logout`。

## 刷新令牌（持久化令牌）

- 换码时上游返回的 `refresh_token` **原样透传**给客户端；我们不签发、不修改。
- 下游拿它来 `/token` 做 `grant_type=refresh_token`，网关原样转发给上游，响应也原样回传。
- 网关只记「这个 refresh 属于哪个适配器」——**只存哈希**（`ADAPTER_ROUTE_INDEX`，0600 JSON），**不存令牌本身**。
- 因此**重启后刷新仍然可用**；索引丢失（文件被删）才会退回 `invalid_grant`，用户重登一次。
- 上游轮换 refresh token 时，新值会被重新索引；旧值到上游自然失效。

## 安全边界（评审结论，已知取舍）

网关**不做客户端认证**：client_id / client_secret 只是转发，真正的认证在上游。部署时必须满足：

1. 网关与调用方同处一个信任域（内网 / 自建），不面向任意第三方；
2. 上游强制校验 secret 与 redirect_uri（S1 已修：换码时用的是网关自己的 callback）；
3. 前置限流（网关自带每 IP 令牌桶，默认 50/s；仍建议在反代层再按 client_id 限流）与失败监控。
   **`ADAPTER_TRUST_PROXY=1` 的前提**：网关只在一个可信反代之后、且该反代写 `X-Forwarded-For`（推荐 `$remote_addr` 覆盖语义）；直接暴露公网时绝不能开，否则客户端可自行伪造。
4. 回调白名单是全局的——多租户请拆多个实例，或接受跨租户投递的可能；
5. PKCE 可选（强制它会挡住不带 PKCE 的客户端，例如 Logto 的 oauth2 连接器）。

其它：/token 的错误体按上游原样转发；OIDC 封装的 exp 固定 5 分钟；issuer 未设时只告警。
已内置：每 IP 限流、参数长度上限 2048、panic 恢复、`nosniff`/`no-referrer`/`DENY` 响应头、不跟随上游重定向（避免 307 重放凭据）。

## 部署形态：单副本

会话、code、路由表都在内存，签名密钥也在进程内生成——**按单副本设计**。
多副本会各签各的、各记各的，需要粘性会话或共享存储；当前明确不做。

## 验收

```bash
go vet ./... && go test ./... -count=1 -race
```

覆盖：凭据翻译、令牌逐字节转发、上游看到的 client_id/secret、refresh 转发、userinfo 代理、
PKCE 三种分支、state 伪造、redirect 白名单、未知路由、discovery 无 jwks。

## 部署

见 [docs/DEPLOY.md](docs/DEPLOY.md)。