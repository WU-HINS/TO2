# 安全评审（第二轮）：加固复核 + 新面

评审对象：`oauth2-adapter/`　评审类型：修复复核 + 新增攻击面
约束：只写本文件，**未修改任何 .go**。

## 0. 结论

**上一轮三条硬阻断中，S1-1 完全闭环、S1-3 闭环（有残余）、S1-2 只闭环了一半。**
**本轮新增两条「高」：限流键取 RemoteAddr（按 DEPLOY 的反代部署 = 全局限流，默认开启）、限流桶表从不回收（无界内存）。**

| 形态 | 判定 | 依据 |
|---|---|---|
| translate | **条件可上线** | 必须先处理 N1（限流键）与 N2（桶表回收）；N3/N4 建议同批修 |
| oidc | **可上线**（首次） | S1-1 已闭环并实测通过；仅需确认单副本 + S1-3 残余（见 §2.3） |

## 1. 快照与复核方法

快照（2026-12-06T08:37Z，`sha256` 前 8 位）：

| 文件 | sha256[0:8] | 说明 |
|---|---|---|
| config.go | c12396cf | 新增 `RateLimit/Burst` 接线 |
| hardening.go | 0640d6cd | **新增**：限流 / recovery / tooLong / 安全头 |
| mapping.go | 4e94b6e7 | `CheckRedirect` + `Sanitize` + oidc/token 需 path |
| server.go | 947c4dd4 | tooLong 三处、state 先校验、`rt:`、路由 cookie |
| signing.go | 1b8da1e7 | 摘要按 alg 选择 |
| store.go | 60f99900 | 驱逐改 O(1) |
| redirect.go | ada14a45 | 禁 query、限 https/loopback |
| main.go | 212c89e3 | **未改**（`MaxHeaderBytes` 仍未设） |

方法：逐条读修复点 → `go vet` + `go test -count=1 -v`（**全绿，且 `TestReviewOIDCSignatureIsES384` 由 SKIP 变为 PASS**）→ 对无法自动化的点用代码路径 + 部署文档交叉验证。
注意：评审期间文件仍在被改（config.go / server.go 在本轮取证前 1 分钟刚改过），哈希不一致时以 §1 表为准。

## 2. 闭环复核

### 2.1 S1-1 ES384 摘要 —— **完全闭环** ✅

`signing.go` 现在按 `alg` 选摘要：`ES384` → `sha512.Sum384` + `crypto.SHA384`，`RS256/ES256` → `sha256.Sum256` + `crypto.SHA256`；`hashID` 只喂给 RSA 分支（ECDSA 只吃摘要本身），语义正确。

**证据**：`TestReviewOIDCSignatureIsES384` 现在走"用 SHA-384 验签成功"的分支直接 PASS（上一轮只能走 `t.Skip` 的取证分支）。这是本轮最干净的闭环。

建议顺手把该测试里的 `t.Skipf` 取证分支删掉——保留会让"再次退化为 SHA-256"重新变成 SKIP 而不是 FAIL。

### 2.2 redirect 加固 —— **闭环** ✅（配置面留一个洞，见 N6）

已逐项实测（`TestReviewRedirectAllowlist` 全部通过）：

| 形态 | 结果 |
|---|---|
| `?next=//evil`（query 走私） | 拒绝（`parsed.RawQuery != ""`）✅ |
| `http://` 非 loopback | 拒绝 ✅（`http://localhost`/`127.0.0.1`/`[::1]` 放行，合理） |
| `callback/../admin`、`%2e%2e`、`%2E%2E` | 拒绝 ✅ |
| `https://user@host/...`、`#frag`、`host.evil`、`:8443` | 拒绝 ✅ |
| 大小写主机、`:443` 归一化 | 放行（正确）✅ |

### 2.3 S1-3 令牌进 id_token —— **闭环** ✅（残余 1 处）

两道闸门都到位：
1. `Validate()`：`mode=oidc && source=token && path==""` → 启动失败（`TestOIDCTokenSourceNeedsPath` PASS）；
2. `CleanData` → `Sanitize` 递归剥离 `access_token/refresh_token/id_token/client_secret/code/token/authorization`。

**残余**：`ProfileFromToken` 在 `path` 解析失败时仍**回退整份文档**（`mapping.go` 三处 `return document`）。此时 id_token 里会出现"除令牌键以外的全部信封字段"（`token_type`、`expires_in`、`scope`、`openid`…）。不致命，但与"只映射 sub、其余透传"的语义相反，且**无任何日志**，出问题时不可观测。建议：回退时 `log.Printf("profile.path %q did not resolve; falling back to the whole document")`。

### 2.4 S1-2 驱逐 —— **部分闭环** ⚠️

已闭环：CPU/锁。`evictLocked` 现在删一条就返回（O(1)），满载不再全表扫描。这部分改得对。

未闭环：**"随机踢掉别人的状态"仍在**。`for key := range s.m { delete(...); return }` —— 顺序不确定，200k 满载后每个攻击者请求都会挤掉一条**合法**的会话 / code / refresh 路由，比例 = 合法占比。S1-2 的攻击链（低成本填充 → 持续驱逐 → 用户重登）完整保留，只是从"批量 10%"变成"1:1 替换"。

另外：`Put` 在**覆盖一个已存在的 key** 时也会先驱逐一条无关条目（未判 `if _, exists := s.m[key]`）。`at:` 每次刷新都会触发，属慢性磨损。

建议最小改动：`sess:` 用固定槽位（满了直接 503 拒新会话，绝不挤旧会话）；`code:`/`at:`/`rt:`/`pt:` 各自独立限额。

### 2.5 其余已声明修复

| 项 | 状态 | 证据 |
|---|---|---|
| `/userinfo` 上游 4xx 原样转发（R-2） | 闭环 ✅ | `TestReviewUserInfoRelaysUpstreamAuthFailure` PASS |
| state 先校验后消费（M3） | 闭环 ✅ | `server.go` 先比 state 再 `Take`；`TestN*` 通过 |
| cookie 按路由命名 | 闭环 ✅ | `adapter_session_`+`id`，消除跨 provider 会话串用 |
| refresh 独立 `rt:` 命名空间 | 闭环 ✅ | `/userinfo` 只查 `at:`/`pt:`，refresh 不再被当 Bearer 外送 |
| 上游重定向不跟随 | 闭环 ✅ | `CheckRedirect → ErrUseLastResponse`；3xx 会落到 JSON 解码失败 → 502，失败关闭 |
| 安全响应头 | 部分 ⚠️ | 只覆盖 `writeJSON`；302 响应没有（见 N7） |

## 3. 新面

### N1【高】限流键用 `RemoteAddr`，按文档的反代部署 = **全局限流**

**位置**：`hardening.go` `clientIP` 只取 `net.SplitHostPort(r.RemoteAddr)`，**没有 X-Forwarded-For / Real-IP 解析**；`limitedByIP` 只保护 `/token` 与 `*/authorize`。

**前提（默认就成立）**：`docs/DEPLOY.md` 的 nginx 示例是 `proxy_pass http://127.0.0.1:8080;`，且**未设置 `proxy_set_header X-Forwarded-For`**；同时 `config.go` 把 `ADAPTER_RATE_LIMIT` 默认设为 **50**、`BURST 100` —— 也就是说**限流默认开启**。

**后果**：所有公网请求在网关看来都来自 `127.0.0.1`，于是那 50 rps / 突发 100 是**全互联网共享的一个桶**。

- 正常流量超过 50 rps（一个中型登录页的峰值就够了）→ 之后所有人 429。
- **单个攻击者**用 100 并发把桶打空即可让全站登录失败 —— 防护装置变成了 DoS 放大器，比不装限流更糟。
- 反代后面还叠了 `Retry-After: 1`，客户端会立即重试，进一步加剧。

**复现**：按 DEPLOY.md 起 nginx + 网关，然后
````bash
ab -n 400 -c 40 "https://gw.example.com/afdian/authorize?response_type=code&client_id=x&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2F"
# 预期：前 100 个 302，随后大量 429 temporarily_unavailable
````
**建议**（择一，建议 1+3）：
1. 支持可信代理：仅当 `RemoteAddr` 属于 `ADAPTER_TRUSTED_PROXIES`（CIDR 列表）时才采信 `X-Forwarded-For` 的**最右一跳**，否则继续用 `RemoteAddr`（避免 XFF 伪造绕过）。
2. 把限流交给 nginx `limit_req`，代码内置限流默认**关闭**（`ADAPTER_RATE_LIMIT` 缺省 0）。
3. 无论哪种，启动日志必须打印"限流已启用 / 已关闭 + 键类型"，当前只字未提。

### N2【高】限流桶表无界增长：`sweep()` 从未被调用

**位置**：`hardening.go` 有 `(rl *rateLimiter) sweep()`，但**全仓库没有调用点**（`main.go` 的 ticker 只调 `server.Sweep()` → `store.Sweep()`）。

**后果**：`rl.buckets` 是 `map[string]*bucket`，键取自源 IP，**没有条数上限、没有过期回收**。条目只在 `allow()` 里被"重置"，永不删除。

- 直接暴露：僵尸网络 / 云函数池 → 每个新源 IP 一条，永久驻留。
- 反代部署下更吊诡：键恒为 `127.0.0.1`，只有 1 条 —— 所以 N1 的"全局限流"与 N2 的"无界增长"是同一段代码的两种失效模式，取决于是否在反代后面。
- **IPv6**：一个 `/64` 就给攻击者 2^64 个源地址；`curl -6` 轮换源地址即"每个请求一条新桶"。
- 估算 [估算]：每条 ≈ 120–150 B（map 桶摊还 + 键字符串 + bucket 结构体）→ 1000 万源 IP ≈ **1.2–1.5 GB**，且永不释放。对比：`store` 有 200k 上限，限流器反而没有。

**复现**：代码证据（`grep -n "sweep()" hardening.go` 只有定义）；或压测时观察 RSS 随源 IP 数单调上升。

**建议**：
1. `main.go` 的同一 ticker 里加 `server.limiterSweep()`（复用现成的 `sweep()`，2 分钟 cutoff 已写好）；
2. 给 `rl.buckets` 加条数上限（如 100k），超限时随机淘汰一条 —— 注意**别重犯** S1-2 的老路（这里淘汰桶是安全的，桶是无状态派生值，不像会话那样不可重建）；
3. IPv6 按 `/64` 聚合作为键（这是标准做法，同时顺带堵住端口轮换）。

### N3【中】`nonce` 不在长度检查里 → 会话仍是"按字节无界"

`tooLong()`（`hardening.go`，`maxParamLen = 2048`）覆盖的参数是：

| 端点 | 已检查 | **未检查** |
|---|---|---|
| `/authorize` | client_id, redirect_uri, state, scope, code_challenge | **nonce**（直接进 `authorizeSession`，10 分钟） |
| `/callback` | state, code, client_id, redirect_uri, scope | **nonce**、**error_description** |
| `/token` | code, refresh_token, client_id, redirect_uri, code_verifier | — |

同时 `main.go` 仍未设 `MaxHeaderBytes`（默认 1 MB），也没有 `IdleTimeout`。

**后果**：`GET /afdian/authorize?...&nonce=<1 MB>` 会把 1 MB 存进 `sess:`，`storeMaxEntries` 只限条数不限字节 → 200k 条理论上 200 GB。现实估算 [估算]：100 req/s × 1 MB × 600 s TTL = 60k 条 ≈ **60 GB**，且 `Put` 满载后是 1:1 替换，内存会稳定在攻击者设定的水位而不是回落。oidc 模式下同一份 nonce 还会被签名进 id_token，把响应体也放大 1.3 倍。

**建议**：`nonce ≤ 256`（OIDC nonce 实践中 ≤ 128）、`state ≤ 512`、`code ≤ 2048`；`http.Server.MaxHeaderBytes = 16 << 10`。这三处都是单行改动，收益大于成本。

### N4【中】日志放大：`/callback` 不在限流范围，`error_description` 无上限

- `limitedByIP` 的受保护集合是 `/token` + 后缀 `/authorize`，**`/callback` 不在其中**。
- `error_description` 来自攻击者可控的 query（攻击者自己发起 `/authorize` 拿到 state 后构造回调），`log.Printf("... description=%q", ...)` 已做转义（控制字符注入闭环 ✅），但**不截断**。
- 结果：单请求可写 ~1 MB 日志行（`MaxHeaderBytes` 默认 1 MB），且该端点**不限速、不需要 cookie 之外的前置状态**（session 由攻击者自己创建）→ 磁盘打满 / 日志采集器背压。

**复现**：
````bash
# 1) 自己拿一个会话与 state（从 302 的 Location 里取 state）
curl -si "http://HOST:8080/afdian/authorize?response_type=code&client_id=x&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2F" | grep -i '^location\|^set-cookie'
# 2) 带上 cookie，用超长 error_description 打回调
curl -si -b 'adapter_session_afdian=...' "http://HOST:8080/afdian/callback?state=<state>&error=access_denied&error_description=$(head -c 200000 /dev/zero | tr '\0' A)"
````
**建议**：`error_description` 截断到 256 并 `%q` 保留；`/callback` 纳入限流；日志里对上游/客户端字符串统一走一个 `logField(s, max)` 帮助函数。

### N5【中】`Sanitize` 的两面：残余泄漏面 + 合法字段误删

**a) 残余泄漏**：黑名单只列了 snake_case 键，`strings.ToLower(key)` 之后 `accessToken` → `accesstoken` **不等于** `access_token`，因此 `accessToken` / `refreshToken` / `idToken` / `refresh-token` 全部逃逸。任何字段名叫 camelCase 的提供方（JS 风格 API 很常见）都会再次把令牌带进 id_token。

**b) 合法字段误删（更可能先炸）**：黑名单里的 `code` / `token` / `authorization` 是**常见业务字段** —— 邀请码、订单 token、授权状态等。上一轮 `/userdata` 是"全量透传"，现在这些键被静默删除，直接违反 README「其余字段原样透传」的契约，且**没有任何日志**，下游 `profileMap` 只会表现为"字段莫名其妙是空的"。

注意 `sub` 不受影响：`stringAtPath(document, ...)` 在 Sanitize **之前**取值，最后再写回 `out["sub"]` —— 即使 `fields.sub` 指向 `code` 也仍能映射。但其它引用 `code` 的 `profileMap` 会断。

**建议**：把"凭据剥离"收窄到**只服务于 id_token 的包装阶段**（`wrapIDToken` 里对 claims 调一次 `SanitizeClaims`），`/userinfo` 恢复透传；黑名单补 camelCase/连字符变体；被删键记一条 debug 日志。若坚持在 `CleanData` 里删，至少把 `code`/`token` 移出名单（它们不是 OAuth 令牌的形状）。

### N6【中】白名单仍允许"整站通配"，且已被测试固化

`redirectMatches`：`if allowedPath == "/" { return true }` —— 前缀写 `https://logto.example.com`（漏了 `/callback`）即放开该主机**任意路径**。

这条现在被 `TestReviewRedirectAllowlist/allow/https://second.example.com/any/path` 与 `allow/https://second.example.com/` 明确断言为预期行为，等于把风险写进了验收标准。上一轮已提过，本轮仍建议在 `LoadConfigFromEnv` 加一条启动检查：前缀 path 为空 → WARN（或要求显式 `https://host/*` 才允许通配），让"漏写路径"变成可见的运维错误。

### N7【中】携带 `code` 的 302 没有任何缓存/引用头

`setSecurityHeaders` 只在 `writeJSON` 里调用。`redirectToClient` 用 `http.Redirect` 直接返回 302，`Location` 里带着一次性 `code` 与 `state`，但响应**没有 `Cache-Control: no-store`、没有 `Pragma`、没有 `Referrer-Policy`**。

- 302 在没有任何缓存头时，部分中间缓存/企业代理会按启发式缓存；一旦被缓存，`code` 可能被回放给另一个用户。
- `/authorize` 的 302 同样带着 `state` 与 `client_id`，也无缓存头。
- 严重度定位为"中"而非"高"：现代浏览器基本不缓存无头 302，但网关前面通常就是会有共享缓存。

**建议**：在 `redirectToClient` 与 `handleAuthorize` 的 `http.Redirect` 之前调 `setSecurityHeaders(w)` 并补 `Cache-Control: no-store` / `Pragma: no-cache`；顺手加 `Content-Security-Policy: default-src 'none'`。

### N8【提示】cookie：无 `__Host-` 前缀、`Secure` 靠字符串前缀推断

- 名称是 `adapter_session_<id>`，`Path=/`，`HttpOnly` ✅，`SameSite=Lax` ✅（回调是跨站顶层导航，必须 Lax，这点一直是对的）。
- 缺 `__Host-` 前缀。加上它可强制"Secure + Path=/ + 无 Domain"，把 cookie tossing（同域攻击者子域写同名 cookie）关死。前提是 `Secure` 恒为真 —— 而 `Secure` 现在是 `strings.HasPrefix(Issuer, "https://")`，issuer 默认 `http://localhost:8080` 时为假。建议：oidc 或 https 部署下用 `__Host-adapter_session_<id>`，非 https 时打 WARN。
- 每访问一个 provider 就多一个 `Path=/` 的 cookie；多路由部署下浏览器每个请求都要带一串 —— 属整洁性问题，可接受，但要知道有这个成本。

### N9【提示】`/healthz` 依旧是"攻击者的进度条"

仍返回精确 `inFlight` 与 provider 全表 + `started`，而且**不在限流范围内**（`limitedByIP` 只护 `/token` 与 `*/authorize`）。

在 N3 的内存攻击里，攻击者用这个数字可以精确判断"何时到达 `storeMaxEntries`"并据此维持满载。建议 `inFlight` 改分桶（`<1k/10k/100k/full`）或把明细移到仅内网可达的 `/metrics`，并把 `/healthz` 纳入限流。

### N10【提示】panic 恢复会"写两次响应"

`withRecovery` 是最外层，`defer` 里无条件 `writeOAuthError(w, 500, ...)`。若 handler 已经 `WriteHeader(B`)（例如 `relay` 写完 token 后 `wrapIDToken` 再 panic，或 `writeJSON` 编码到一半），恢复路径会再次 `WriteHeader` →
`http: superfluous response.WriteHeader call` 日志噪音 + 客户端收到 200 头 + 500 体这类畸形响应。

建议：包一层记录"是否已写"的 `ResponseWriter`，已写则只记日志不重写；或把 `writeOAuthError` 换成只在 `!written` 时调用的版本。

### N11【提示】429 的语义

限流命中返回 `429 + {"error":"temporarily_unavailable"}`。OAuth2 没有 429 语义，多数客户端把 `temporarily_unavailable` 当"provider 故障"并**立即重试**，与 `Retry-After: 1` 叠加会把过载维持住。建议要么返回 503 让客户端按退避处理，要么在 README 明确"429 时客户端必须指数退避"。

### N12【提示】`ADAPTER_RATE_LIMIT=0` 会**静默关闭**限流

`newRateLimiter`：`if rate <= 0 { return nil }`，`allow` 对 nil 放行。于是把限流设为 0（常见"先关掉看看"的运维动作）后，进程行为与"限流生效"完全无法区分，启动日志也不提。建议 0 时 `log.Printf("WARN: rate limiting disabled")`。

### N13【提示】静态比较非恒定时间 —— 判定不可利用

`state`、`record.ClientID`、`record.RedirectURI`、`pkceS256(verifier) != challenge` 都是普通字符串比较。逐字节时间差：

- 要利用 `state` 比较，攻击者必须先持有该会话的 cookie（`store.Get("sess:"+cookie)` 在比较之前），而 cookie 本身就是 192 位随机数 —— 拿到它就没必要猜 state 了。
- PKCE 那一条更无从利用：比较对象是 SHA-256 摘要，猜摘要等于求原像。

**结论：不可利用，仅作记录**。若想消除审计疑虑，`state` 改用 `subtle.ConstantTimeCompare`（成本一行）。

### N14【提示】驱逐仍是"随机"：S1-2 的可用性侧未闭环（见 §2.4）

补充一条副作用：`Put` 在 key **已存在**且表满时，仍会先删一条无关条目再覆盖 —— `rt:` 每次刷新、`at:` 每次续期都会触发。建议先 `if _, ok := s.m[key]; !ok && len(s.m) >= storeMaxEntries { evictLocked() }`。

### N15【提示】上游错误体仍逐字节回传

`relay`（`status >= 400`）与 `handleUserInfo`（`status >= 400`，本轮新增的 R-2 行为）都把上游文档原样写回。上游的 `error_description` 可能含内部标识、SQL 片段、请求 ID 之类。R-2 的取舍（401 必须保持 401）是对的，但**内容**可以只回 `{error, error_description}` 的裁剪版。建议加白名单，避免整份 body 外泄。

### N16【提示】JWKS 仍标 `no-store`

`handleJWKS` 走 `writeJSON`，因此 `Cache-Control: no-store`。而 kid 每次重启都变、客户端靠"kid 未命中 → 重拉 JWKS"工作 —— no-store 会让尊重它的客户端**每次验签都回源**，重启后全网同时回源。建议 `/jwks.json` 单独用 `public, max-age=300`，其余保持 `no-store`。这条上一轮提过，仍未处理（不阻断上线）。

## 4. 修复优先级

| 顺序 | 项 | 级别 | 改动量 | 阻断上线 |
|---|---|---|---|---|
| 1 | N1 限流键（可信代理 + XFF，或默认关闭） | 高 | ~25 行 | **是** |
| 2 | N2 桶表回收（挂 ticker + 条数上限 + IPv6 /64） | 高 | ~20 行 | **是** |
| 3 | N3 nonce 上限 + `MaxHeaderBytes` | 中 | ~5 行 | 建议 |
| 4 | N4 `error_description` 截断 + `/callback` 纳入限流 | 中 | ~5 行 | 建议 |
| 5 | N5 `Sanitize` 收窄到 id_token + 补 camelCase | 中 | ~15 行 | 建议 |
| 6 | N7 302 补 no-store + 安全头 | 中 | ~4 行 | 建议 |
| 7 | §2.4 会话池不再互相淘汰 | 中 | ~30 行 | 公网暴露时 |
| 8 | N6 启动期 WARN 无 path 前缀 | 中 | ~10 行 | 否 |
| 9 | N10/N11/N12/N14/N16 | 提示 | 各 1–5 行 | 否 |

## 5. 上线判断

- **translate：条件可上线。** 先修 N1 + N2 —— 这两条是"防护装置本身变成失陷点"，且**默认配置就中招**（限流默认 50 rps + DEPLOY 的 `proxy_pass` 无 XFF）。修完后单副本 + 反代限速 + 来源网段收口，可以上。
- **oidc：可上线（本轮首次）。** S1-1 已实测闭环，S1-3 有 `Validate` + `Sanitize` 双保险。剩两件事：确认单副本（多副本仍 ~50% 验签失败，属已知限制），以及补 §2.3 的回退日志 + N16 的 JWKS 缓存策略。

## 6. 未覆盖

- 未做真实压测：N1/N2/N3 的所有字节与 rps 数字均为静态估算。
- `forwarding_test.go` / `review_test.go` 的测试设计质量（例如把通配当预期、把 ES384 缺陷写成 Skip）只在本报告相关处点评，未做系统评审。
- `Dockerfile` / `Makefile` / `scripts/run-local.sh` 的构建与供应链面未看。
- nginx 侧的真实部署（`limit_req`、`real_ip`、TLS 终止位置）无法在本环境验证。

## 7. TODO（时间预算内未完成）

- [ ] **N1 / N2 的一手验证**：需真实 nginx + 两个客户端才能证明「单桶全局限流」，本轮只有代码 + `docs/DEPLOY.md` 的交叉证据（`proxy_pass` 无 `X-Forwarded-For`）。
- [ ] **未做压测**：N1 的 50 rps 饱和点、N2 的每桶字节数、N3 的 60 GB 水位全是静态估算。建议 `ab`/`hey` + `runtime.MemStats` 复测。
- [ ] **N3 内存爆炸未实测**：只验证了 `tooLong` 参数清单里没有 `nonce`，未构造 1 MB nonce 观察 RSS。
- [ ] **N5 字段误删影响面未评估**：`code`/`token` 被删是行为回归，但没查 Logto 侧 `profileMap` 是否真的用了这些键。
- [ ] **N2 的 IPv6 聚合方案**未选型（`/64` vs `/56`），也未评估 NAT 共享桶的副作用。
- [ ] **N10 的 panic 路径**未构造真实 panic（`forwardCodes` 里 `s.mappings[record.RouteID]` 为 nil 在配置冻结下不可达），结论来自代码阅读。
- [ ] **测试集质量**：`TestReviewRedirectAllowlist` 把整站通配断成预期、`TestReviewOIDCSignatureIsES384` 仍留 `t.Skipf` 取证分支 —— 两处都会让后续回归漏报。
- [ ] `Dockerfile` / `Makefile` / `scripts/run-local.sh` 的构建与供应链面仍未看。

---
评审：sec-audit-2 · 快照 2026-12-06T08:37Z · 未修改任何 `.go` 文件

## 处置记录（Lead）

| 编号 | 处置 | 回归 |
| --- | --- | --- |
| N1 | 限流键支持 `ADAPTER_TRUST_PROXY=1`：反代后按 `X-Forwarded-For` 首段计桶；DEPLOY 的 nginx 片段补上 `proxy_set_header X-Forwarded-For` | `TestTrustProxyUsesForwardedFor` |
| N2 | `Server.Sweep()` 现在同时回收限流桶（main 每分钟调用），桶表不再无界 | `TestLimiterBucketsAreRecycled` |
| N3 | `nonce` / `code_challenge_method` 纳入长度上限 2048；`http.Server.MaxHeaderBytes = 64 KiB` | `TestSecurityHeadersAndParamCaps` |
| N4 | `/callback` 纳入限流；日志里的 `error_description` 截断到 200 字符、错误码 64 | 代码审查 |
| N5 | `Sanitize` 白名单收窄到明确凭据（access/refresh/id token、client_secret、authorization），不再误删 `code`/`token` 这类业务字段；补 camelCase 变体 | `TestNestedCredentialsAreStripped` |
| N7 | 所有 302 响应加 `Cache-Control: no-store` | `TestRedirectsAreNotCacheable` |
| S1-2 残余 | 接受：满载时 1:1 随机替换，换来 O(1) 与内存上界 | 文档 |

未做（保留为 TODO）：真实压测、nginx 实测、`__Host-` cookie 前缀、`/healthz` 分桶。
