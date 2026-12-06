# oauth2-adapter 协议符合性评审（翻译层）

评审对象：`oauth2-adapter/` 当前实现（纯翻译层：默认令牌原样转发，`mode=oidc` 时另签 ES384 id_token）。
评审方式：逐行读 `server.go / mapping.go / redirect.go / pkce.go / signing.go / store.go / config.go / main.go`，
对照 RFC 6749 / 6750 / 7636 / 9207 / 9700、OIDC Core 1.0 / Discovery 1.0。
基线证据：`go vet ./...` 无告警，`go test ./...` 通过（1.39s）——**测试通过不代表下列问题不存在**：S1、S2 均无测试覆盖。

---

## 0. 结论

**共 23 条：严重 4 / 中 11 / 提示 8。按现状不可上线。**

三条卡点，任一未解决都不该对外：

1. **S1 上游 code 兑换的 `redirect_uri` 传错对象**：authorize 腿把网关 callback 当 redirect_uri 给了上游（`server.go:233`），token 腿却把**客户端**的 redirect_uri 给了上游（`server.go:441`）。RFC 6749 §4.1.3 要求两者 MUST be identical，任何严格执行的上游都回 `invalid_grant`——翻译链路对这类上游 100% 登录失败。
2. **S2 网关不做客户端认证，且没有 per-client 注册表**：redirect 白名单是全局前缀（`redirect.go:40-53`），client_id 由调用方自选（`server.go:178`）。结论见 §1：在 confidential client 下**不满足 RFC 6749 §3.2.1 的 MUST**，在 public client 下**又因为强制要求 secret 而不可用**——两头都不合格。
3. **S3 + S4 全内存状态 + 每进程密钥**：多副本时 code 兑换、refresh、userinfo 与 id_token 验签全部随机失败（`store.go:18-26`、`signing.go:18-30`）。要么单副本 + sticky，要么换 Redis + 持久密钥，不能留到"以后再说"。

上线前的最小闭环：S1 修一处、S3/S4 明确部署约束（单副本写进 DEPLOY.md 或换存储）、S2 给出书面决策（接受"网关是转发器"并加限流 + per-client 前缀 + 强制 PKCE，或加 client registry），再修 M1/M2/M3/M7 的错误语义与状态机。

---

## 1. Q1 · "网关不认证客户端"在 RFC 6749 §3.2.1 / §5.3 下算什么

**定性**：不是"简化 AS"，而是**规范外的一层"认证代理"（delegated client authentication）**。网关对外暴露了完整的 AS 表面（`/authorize`、`/token`、`/userinfo`、discovery、jwks），并且**自己签发**一次性 code（`server.go:307-321`）与自造不透明 handle（`server.go:547-551`）。一旦它签发凭证，对客户端而言它就是 AS，§2.3 / §3.2.1 的认证义务就落在它身上：

> RFC 6749 §3.2.1：confidential client（或被发放了客户端凭据的客户端）**MUST** authenticate with the authorization server。

当前实现只在 `server.go:362-368` 检查"提供了非空 client_id + client_secret"，然后**原样转发**（`server.go:686-695`、`mapping.go:210-213/223-225`）。因此：

- **对 confidential client**：不满足 §3.2.1。`server.go:398` 的 `record.ClientID != clientID` 只是标签比对，client_id 是公开信息，任何知道它的人都通过这一关。真正的门是上游的 secret 校验——即**网关把 §3.2.1 的义务整体外包给上游**，规范里没有这条路径。
- **对 public client**：`extractClientCredentials` 要求 secret 非空（`server.go:691-694`），否则 401（`server.go:362-368`）；discovery 只广告 `client_secret_post/basic`，没有 `none`（`server.go:140`）。于是"code + PKCE 的公开客户端"这一 RFC 7636 主场景**直接不可用**（M11）。反过来说，若放开 public client，网关侧就**只剩 PKCE 一个真实凭据**——这恰好是可接受边界的支点。

**§5.3（Access Token Scope）不是本问题的来源**：客户端省略 scope 时用 mapping 默认值兜底（`mapping.go:179-185`），符合 §5.3 "process the request using a pre-defined default value" 的第一分支；响应里的 `scope` 原样透传，符合 §5.1 "otherwise REQUIRED"。真正的缺口是**网关不做 scope 白名单/降级**（H8），实际授权范围完全由上游裁决。

### 1.1 风险（按可利用性排序）

| 风险 | 说明 |
|---|---|
| 无认证的上游代理 | `/token` 对任何调用方开放，无速率限制、无 client 维度配额，可被当作上游 token 端点的凭据猜测放大器与探测面（`server.go:353-380`） |
| 跨租户 redirect_uri 复用 | 白名单是全局前缀（`redirect.go:40-53`、`config.go:40-44`），租户 A 可用租户 B 的 callback 路径发起授权，向 B 的回调注入 A 的 code（B 兑换必然 `invalid_grant`，但这是跨租户的未授权投递） |
| "code 属于客户 X"不可证明 | 网关无法证明调用者就是 X；PKCE 缺失时（M5 允许缺失），拿到 code + client_id + redirect_uri 即可兑换 |
| 凭据中转面 | client_secret 明文经过网关内存；当前日志未打印 secret（`server.go:491` 只打错误），但 `mapping.go:215` 的 URL 与错误会进日志 |

### 1.2 可接受的边界（建议写成不变量）

仅当同时满足才可接受：

1. 网关与调用方同处一个信任域（内网 / 自建中间件），不是面向任意第三方的公共 AS；
2. 上游**强制**校验 client_secret 与 redirect_uri 精确匹配（S1 修好后才谈得上）；
3. 网关前置限流（按 client_id + IP）与失败监控；
4. **所有路由强制 PKCE S256**（把网关侧的持有证明做实，见 M5）；
5. redirect 白名单升级为 per-client（哪怕只存 client_id → 前缀列表），否则"跨租户"永远存在；
6. 文档明确写"网关不做客户端认证，认证在上游"，并明确是否支持 public client（M11）。

不建议：不加注册表却继续广告 `client_secret_basic`，那会让客户端误以为存在认证保证。

---

## 2. Q2 · `/token` 错误码语义（对照 RFC 6749 §5.2）

主干正确，边界错误码与上游透传不合规。

| 场景 | 实现 | 规范 | 判定 |
|---|---|---|---|
| 表单不可解析 | 400 `invalid_request`（`server.go:356-360`） | §5.2 invalid_request | 通过 |
| 缺 client 凭据 | 401 `invalid_client` + `WWW-Authenticate: Basic`（`server.go:362-368`） | §5.2：Basic 场景必须 401 + WWW-Authenticate | 通过（challenge 建议带 `error="invalid_client"`） |
| 缺 grant_type | 400 `invalid_request`（`server.go:375-376`） | §5.2 | 通过 |
| 不支持的 grant_type | 400 `unsupported_grant_type`（`server.go:377-378`） | §5.2 | 通过 |
| 缺 code | 400 `invalid_request`（`server.go:383-388`） | §4.1.3 / §5.2 | 通过 |
| 未知/过期/已用 code | 400 `invalid_grant`（`server.go:390-395`） | §5.2 invalid_grant | 通过 |
| code 属于另一 client | 400 `invalid_grant`（`server.go:397-402`） | §5.2（也可 unauthorized_client） | 通过 |
| 缺 / 不匹配 redirect_uri | `invalid_request` / `invalid_grant`（`server.go:404-414`） | §4.1.3 + §5.2 | 通过 |
| 缺 code_verifier | 400 `invalid_request`（`server.go:416-421`） | RFC 7636 §4.6 把验证失败统一归 invalid_grant | 偏差 H6（已被测试固化） |
| verifier 不匹配 | 400 `invalid_grant`（`server.go:423-427`） | RFC 7636 §4.6 | 通过 |
| 上游 4xx/5xx | **原样透传状态码与响应体**（`server.go:506-511`） | §5.2 要求 JSON + 六码之一 | 不合规 M1 |
| 上游网络/解码失败 | 502 `temporarily_unavailable`（`server.go:480/492`） | 该码只出现在 §4.1.2.1（授权端点），§5.2 无 | 不合规 M2 |
| 签名失败 | 500 `server_error`（`server.go:555-561`） | §5.2 未定义 500 | 偏差 M2 |
| 缓存头 | `Cache-Control: no-store` + `Pragma: no-cache`（`server.go:711-713`） | §5.1 MUST | 通过 |

两个次序问题（写在 §2 但不属于错误码语义）：

- **M4**：code 在调用上游**之前**就被 `Take`（`server.go:430-443`）。上游 5xx 或超时后客户端重试 → `invalid_grant`，把"服务端可恢复故障"变成"必须重新登录"。
- **M3**：`/callback` 先 `Take` 会话再校验 state（`server.go:273-287`），见 §4。

---

## 3. Q3 · refresh_token 的路由查找（`at:` 前缀）会不会串号 / 影响可用性

**两问都是"会"。**

查找逻辑：`at:<token>` → `routeRecord{RouteID}` → `mapping.Refresh`（`server.go:454-477`）；写入点 `server.go:521-525`，access_token 与 refresh_token **共用同一前缀**，refresh 固定 30 天 TTL。

### 3.1 串号路径（M7）

1. **令牌类型混淆**：`/userinfo` 也查 `at:`（`server.go:641-663`），因此把一个 refresh_token 当 Bearer 交给 `/userinfo` 时，网关会把它作为 Bearer **转发给上游 userinfo**，refresh token 因而进入上游访问日志。
2. **key 不含 routeID**：两个映射产生相同令牌串时后者覆盖前者（例如同一 provider 的两套环境、或测试桩返回固定令牌），userinfo / refresh 走进**错误的 mapping**；轻则 5xx，重则用错 mapping 的 `fields.sub` 产出一个错误身份的 profile（`mapping.go:297-314`）。
3. **没有 client 绑定**：refresh 分支不比对 `clientID` 与签发时的客户端（`server.go:446-486`），跨 client 重放只能靠上游拒绝——结果正确但慢，且错误信息是上游透传（M8）。

### 3.2 可用性（S3）

- 索引只在进程内存（`store.go:18-26`）。多副本：A 签发、B 收到 refresh → `invalid_grant "unknown refresh token"`（`server.go:455-461`）→ 客户端强制重登；滚动发布 = **全体 refresh 失效**（上游仍认为有效）。
- 同一根因更重地打在 code 上（登录直接失败），打在 `/userinfo` 上是全量 401（`server.go:641-646`；H7 又把"网关不认识"与"上游拒绝"混成同一个 401，故障不可分辨）。
- refresh 轮换后旧串仍留在 `at:` 里 30 天，重放旧串打到上游得到 400 并透传（可接受），但网关侧陈旧索引持续增长。

### 3.3 建议

1. key 加两个维度：`rt:<routeID>:<sha256(token)>` 与 `at:<routeID>:<sha256(token)>`，同时消除串号与"明文令牌作 map key"；`/userinfo` 只查 `at:`。
2. `rt:` record 存 `ClientID`，refresh 时先比对，不一致直接 `invalid_grant`（不产生上游调用）。
3. 存储换共享 TTL 存储（Redis），或**把单副本写死**：discovery/DEPLOY.md 明确"必须单副本 + sticky"；`/healthz` 暴露错副本计数；`unknown refresh token` 打单独指标。
4. 上游 400 `invalid_grant` → 网关回 400 `invalid_grant` 并**同时清除 `rt:` 索引**（当前只靠 TTL）。

---

## 4. Q4 · state / nonce / PKCE 绑定完整性；OIDC 模式 aud/iss/nonce

### 4.1 绑定链路现状

| 环节 | 绑定物 | 存储 / 校验 | 结论 |
|---|---|---|---|
| 客户端 → 网关 authorize | client_id、redirect_uri、state、nonce、code_challenge | 会话 `sess:<sid>`，10m（`server.go:213-221`） | 成立；nonce 只被存下（`server.go:218`） |
| 网关 → 上游 authorize | 自造 `upstreamState` + 网关 callback | `server.go:199-233` | 成立（state 由网关生成，客户端不可预测） |
| 上游 → 网关 callback | state 比对 | `server.go:283-287` | 成立，但**先 Take 后比对**（M3） |
| 网关 → 客户端 callback | 回显客户端 state | `server.go:344-346` | 成立 |
| code → 客户端 | client_id / redirect_uri / code_challenge / nonce 全量落库，2m | `server.go:314-321` | 成立 |
| 客户端 → `/token` | client_id → redirect_uri → PKCE 顺序校验 | `server.go:397-428` | 顺序正确；PKCE 是唯一真正的持有证明 |

### 4.2 缺口

- **M3（中）**：会话在 state 校验前被消费（`server.go:273-287`）。`SameSite=Lax` 允许顶层跨站 GET 导航携带 cookie，第三方页面把用户导航到 `/{id}/callback?code=x&state=y` 即可烧掉正在进行的授权会话 → 登录 DoS，真实回调随后报 `unknown or expired session`。建议：先 `Get` 比 state，通过后再 `Take`。
- **M5（中）**：PKCE 可选（`server.go:192-197`），无 `code_challenge` 时 `record.CodeChallenge == ""` 直接跳过校验（`server.go:416`）。RFC 9700 要求 code 流对所有客户端使用 PKCE；在"网关不做客户端认证"的前提下，缺 PKCE 等于**没有客户端侧凭据**。建议：全路由强制 S256，缺失即 `invalid_request`。
- **M6（中）**：所有路由、所有并发授权共用一个 cookie 名 `adapter_session`（`server.go:14/223-231`）。同一浏览器并行两个 provider 或两个标签页 → 后写覆盖 → 先者 callback 报 `unknown or expired session`；cookie 也未绑定 route。建议：cookie 名带 route id，或把 `sess` 句柄编码进网关→上游的 state，不依赖 cookie。
- **H4（提示）**：授权响应没有 `iss`（RFC 9207）。多路由共用同一客户端 redirect_uri 时，mix-up 防护只剩 state。
- **H5（提示）**：nonce **完全不转发上游**——`mapping.AuthorizationURL(state, _ string, …)` 的第二个形参被丢弃（`mapping.go:167`），调用点仍传入（`server.go:233`），测试固化了"不得转发"（`forwarding_test.go:244-246`）。这是**死参数**：不转发就不该出现在签名里；且未来若要校验上游 id_token，nonce 绑定已无从谈起（当前也确实不校验，见 M9）。
- **H1（提示）**：`pkceS256(verifier) != record.CodeChallenge`（`server.go:423`）非常量时间比较，应改 `subtle.ConstantTimeCompare`。

### 4.3 OIDC 模式（`mode=oidc`）的 aud / iss / nonce

`wrapIDToken`（`server.go:577-606`）的声明集 = profile 全量 + `iss`(597) + `aud`(598) + `iat`(599) + `exp`(600) + `nonce`(601-603)。

| 项 | 现状 | 判定 |
|---|---|---|
| iss | `Issuer + "/" + routeID`（`server.go:597`），与 discovery 的 `issuer`（`server.go:134`）逐字一致 | 通过；但依赖 `ADAPTER_ISSUER`，缺省只 WARN（M10） |
| aud | `clientID` 字符串（`server.go:598`），取自 code record，从未被校验 | 形态合规（OIDC Core §2 允许单值字符串）；语义上是"调用方自报的 aud"，与 S2 同源 |
| sub | `CleanData` 强制要求声明的 sub 字段存在（`mapping.go:297-314`），缺失即 500（`server.go:555-561`） | 通过（不会签发无 sub 的 id_token，这点做得好） |
| nonce | 来自 code record（`server.go:601-603`）；refresh 分支传 `""`（`server.go:485`） | 通过（与 OIDC Core §3.1.3.6 / §12.2 一致：兑换带 nonce、refresh 不带） |
| exp | 固定 `now+5m`（`server.go:600`），与上游 `expires_in` 无关 | 偏差 M9：access_token 活 1h 时客户端会因 id_token 过期提前登出 |
| at_hash / auth_time / azp | 网关不生成，但 **profile 里的上游同名声明原样进签名** | 偏差 M9 |
| 上游 id_token | 被**覆盖**（`server.go:563-570`），且网关从不校验它 | 设计使然（封装而非翻译），但意味着"认证事件"由网关依据 profile 断言，而非转发上游的签名断言 |
| sub 的稳定性 | sub 是上游原始 subject（`mapping.go:311`），iss 是 per-route | 通过（不同 route 不会混）；但 `subject_types_supported: ["public"]`（`server.go:147`）是对上游 subject 语义的**未核实断言** |
| JWKS | 单一 `/jwks.json`（`server.go:102-110`），kid 每进程随机（`signing.go:24-29`），无轮换重叠 | 不合规 S4：多副本/重启后 kid 变了而客户端缓存未刷新 |

**M9 建议**：id_token 声明改白名单（sub/email/email_verified/name/picture + 必需的 iss/aud/iat/exp/nonce），而不是"profile 全量 + 覆写关键项"；`exp = min(5m, 上游 expires_in)`；按需补 `at_hash`（code 流可选）与 `auth_time`。

---

## 5. 分级清单（文件:行 · 影响 · 建议）

### 严重

**S1 · 上游 code 兑换的 redirect_uri 传错对象**
位置：`server.go:233`（authorize 腿用 `s.callbackURL(name)`）vs `server.go:441`（token 腿用客户端的 `redirectURI`）。
影响：RFC 6749 §4.1.3 要求 token 请求里的 redirect_uri 与授权请求中的**完全一致**。凡严格执行的上游一律 `invalid_grant`，翻译链路对该上游 100% 登录失败。当前测试只断言了 authorize 腿（`forwarding_test.go:238-240`）与 client_id/secret（`:281-286`），**恰好漏掉这一条**，所以 `go test` 全绿。
建议：token 腿固定发送 `s.callbackURL(record.RouteID)`；客户端的 redirect_uri 仅用于本地比对（`server.go:404-414` 保持不动）。若某上游不需要该字段，用配置关闭，而不是传错值。补一条"上游收到的是网关 callback"的断言。

**S2 · 网关不认证客户端，且没有 per-client 注册表**
位置：`server.go:178-190`（client_id/redirect_uri 由调用方自选）、`server.go:362-368` 与 `686-695`（只查非空）、`redirect.go:40-53` 与 `config.go:40-44`（全局前缀白名单）、`server.go:353-380`（无速率限制）。
影响：RFC 6749 §2.3/§3.2.1 的认证义务被静默外包给上游；`server.go:398` 的 client_id 比对不构成安全性质。可被当作无认证的上游代理（凭据猜测放大器），并存在跨租户 redirect_uri 投递。
建议：见 §1.2 的六条不变量。最小可落地版：per-client 前缀映射（client_id → 前缀列表）+ 按 client_id 限流 + 强制 PKCE + 文档写明"不做客户端认证"。

**S3 · 全内存状态 → 多副本/重启即故障**
位置：`store.go:18-26`；写入点 `server.go:213`（sess 10m）、`314`（code 2m）、`521-545`（at:/pt:）。
影响：无 sticky 的多副本下登录失败（code 落到错副本 → `invalid_grant`）、refresh 全失效、userinfo 全 401；滚动发布等于全体下线。`store.go:15-17` 的注释承认了这一点，但没有强约束。
建议：二选一并写死——(a) Redis（推荐，key 设计见 §3.3），或 (b) 文档 + 部署模板强制单副本，并在 `/healthz` 暴露 unknown-refresh 计数。

**S4 · OIDC 签名密钥每进程随机、无轮换窗口**
位置：`signing.go:18-30`、`main.go:47-54`、`server.go:102-110/145`。
影响：多副本时客户端拿 A 的 JWKS 验 B 签的 id_token → 间歇性验签失败；单副本重启也是一次 kid 变更，缓存过 JWKS 的客户端在重取前无法验签。
建议：密钥来自外部（文件/KMS/Secret），JWKS 保留"当前 + 上一把"；或与 S3 一起声明单副本。

### 中

**M1 · 上游错误响应原样透传** — `server.go:506-511`
影响：违反 §5.2（错误必须是 JSON + 六码之一）；上游 HTML/403/网关页直接落到客户端、解析失败被当成未知错误；上游 `error_description` 一并透给客户端。
建议：归一化到 §5.2 六码（默认 `server_error`，invalid_grant/invalid_client/invalid_scope/unauthorized_client 透传），description 只留简短分类，原文进日志。

**M2 · `temporarily_unavailable` 用在 token 端点** — `server.go:480`、`492`（同类 `555-561` 的 500 server_error）
影响：§5.2 的错误码集合里没有 temporarily_unavailable（它属 §4.1.2.1），客户端库按未知码处理，重试策略失效。
建议：网络/超时 → 503 + `Retry-After` + `server_error`；签名失败 → 500 `server_error`。

**M3 · callback 先消费会话后校验 state** — `server.go:273-287`
影响：`SameSite=Lax` 允许顶层跨站 GET，第三方页面可烧掉受害者会话（登录 DoS），失败后也无法重试。
建议：`Get` → 比 state → 成功后 `Take`。

**M4 · code 在上游兑换前被消费** — `server.go:430-443`（`Take` 早于 `relayTokenResponse`）
影响：上游 5xx/超时后重试得 `invalid_grant`，可恢复故障升级为强制重登；也丢失"哪次失败对应哪个 code"的可观测性。
建议：上游成功后再 `Take`（并发安全由 `Take` 的原子性保证）；或先置 in-flight，允许失败重放一次。

**M5 · PKCE 可选，可完全缺省** — `server.go:192-197`、`416-428`
影响：RFC 9700 要求 code 流使用 PKCE；在"不认证客户端"的形态下，缺 PKCE 时网关侧没有任何持有证明。
建议：强制 S256（缺失即 `invalid_request`）。

**M6 · 单一 cookie 承载全部路由与并发授权** — `server.go:14`、`223-231`、`252-257`
影响：并发授权互相覆盖 → `unknown or expired session`；`server.go:267` 的 `session.RouteID != name` 能挡住跨路由，但体验是硬失败。
建议：cookie 名带 route，或把 sess 句柄编码进 state。

**M7 · `at:` 单命名空间混装 access/refresh，key 不含 route** — `server.go:521-525`、`641-663`
影响：类型混淆（refresh 当 Bearer 转发上游）、跨 provider 串号导致走错 mapping（详见 §3）。
建议：`at:/rt:` + routeID + `sha256(token)`；`/userinfo` 只查 `at:`。

**M8 · refresh 分支不校验 client 绑定** — `server.go:446-486`
影响：跨 client 重放只能靠上游拒绝（多一次 RTT 与上游配额），错误来自透传。
建议：`rt:` record 存 `ClientID`，先比对再转发。

**M9 · id_token 声明 = 上游 profile 全量透传** — `server.go:591-605`
影响：上游 `azp/auth_time/at_hash/sid` 等原样进签名 JWT；profile 中任何 PII 被网关签名背书并进入客户端日志/转发链；`exp` 固定 5 分钟与 access_token 生命周期脱钩。
建议：声明白名单 + `exp=min(5m, expires_in)`；对 `source=token` 且 `profile.path` 解析失败时回退整份文档的行为（`mapping.go:318-340`）加日志，避免整份信封进 JWT。

**M10 · iss 依赖 ADAPTER_ISSUER，缺省只 WARN** — `config.go:35-38`、`main.go:26-28`、`server.go:597`
影响：反代/内网地址下 iss 与客户端看到的真实 issuer 不一致 → 所有 OIDC 客户端验 iss 失败；discovery 一并错。
建议：非 localhost 且未显式设置 issuer 时**拒绝启动**（当前只 WARN），或在 `/healthz` 回显推导结果。

**M11 · discovery 广告的认证方式与实现能力冲突** — `server.go:139-140` vs `server.go:691-694`
影响：只广告 secret 两种且实现强制 secret 非空 → public client（none + PKCE）不可用；但 `response_types=code` 与 `code_challenge_methods_supported` 又暗示支持原生/SPA 客户端；同时"广告了认证方式"会让读者误以为 §3.2.1 已被满足。
建议：要么加 `none` 并允许空 secret（此时强制 PKCE），要么在 discovery 与文档里明确"不支持 public client"。

### 提示

**H1 · PKCE 比较非常量时间** — `server.go:423` → 改 `subtle.ConstantTimeCompare`。

**H2 · Basic 凭据未按 §2.3.1 做 form 编码；两种方式并存不拒绝** — `mapping.go:223-225`（`SetBasicAuth` 直接编码原始值）、`server.go:686-695`（Basic 与 body 并存时静默取 Basic）
影响：secret 含 `:`、`%`、`+` 时上游鉴权失败；§2.3.1 要求每次请求只用一种认证方式。
建议：按 §2.3.1 处理编码差异；两者并存回 `invalid_request`。

**H3 · `/userinfo` 的 Bearer 解析大小写敏感、仅支持 GET** — `server.go:609-611`
影响：RFC 6750 §2.1 方案名大小写不敏感，`bearer <t>` 被判 401。
建议：按空白切分后 `EqualFold`；同时注册 POST。

**H4 · 缺 RFC 9207 授权响应 iss** — `server.go:326-350`
影响：多路由共用同一 redirect_uri 时 mix-up 防护只剩 state。
建议：响应加 `iss`，discovery 加 `authorization_response_iss_parameter_supported`。

**H5 · nonce 形参被丢弃（死参数）** — `mapping.go:167`、调用点 `server.go:233`、测试固化 `forwarding_test.go:244-246`
影响：上游 leg 无 nonce 绑定（当前因不校验上游 id_token 而无害），但接口在撒谎，后续改动易踩空。
建议：删形参，或注释明确"nonce 只用于网关签发的 id_token"。

**H6 · 缺 code_verifier 返回 invalid_request** — `server.go:416-421`
影响：RFC 7636 §4.6 把验证失败统一归 `invalid_grant`；同一类客户端 bug 得到两种错误码。
建议：若改，同步改 `forwarding_test.go:385-387`。

**H7 · `/userinfo` 把"网关不认识"与"上游拒绝"混为 401** — `server.go:641-646`
影响：多副本/重启后合法 token 全量 401，放大 S3 的不可观测性。
建议：区分 `error_description`（unknown_handle / upstream_rejected）+ 独立指标。

**H8 · 无 scope 白名单 / 降级** — `server.go:233`、`mapping.go:179-185`
影响：§5.3 的默认值分支满足，但客户端可申请任意 scope，越权范围完全由上游裁决。
建议：per-route `allowedScopes`，越界回 `invalid_scope`。

---

## 6. 修复顺序

1. **S1**（一处 + 一条测试）——不修则真机上游换不到 token，其余都是纸面。
2. **S3 + S4 的部署决策**——单副本写死，或 Redis + 持久密钥；该决定牵动 M7 的 key 设计。
3. **S2 的书面决策**——接受"转发器"定位（限流 + per-client 前缀 + 强制 PKCE），或加 client registry。
4. **M3 / M4**（状态机时序）、**M7 / M8**（key 命名 + client 绑定）。
5. **M1 / M2**（错误归一化，配表驱动测试）。
6. **M5 / M9 / M10 / M11**（协议表面与声明集），最后补 H 级。

## 7. 验收清单（当前缺口已标注）

- [ ] token 腿发往上游的 redirect_uri == 授权腿的网关 callback（S1，现无覆盖）
- [ ] 上游返回 HTML/403 时客户端收到 `application/json` + §5.2 六码（M1）
- [ ] 伪造 state 的 callback 不消耗会话，真实 callback 仍成功（M3）
- [ ] 上游 502 后重试同一 code 可成功（M4，需先定 in-flight 语义）
- [ ] 无 code_challenge 的 authorize 被拒（M5）
- [ ] 同浏览器并行两个 route 的授权互不干扰（M6）
- [ ] refresh token 作为 Bearer 调 `/userinfo` 被本地拒绝（M7）
- [ ] 另一 client 的 refresh token 在本地 `invalid_grant` 且**未**产生上游调用（M8）
- [ ] id_token 声明集 == 白名单；`exp <= 上游 expires_in`（M9）
- [ ] 未设置 ADAPTER_ISSUER 且非 localhost 时启动失败（M10）
- [ ] 两副本 / 重启后的行为符合选定部署模型（S3/S4，需集成环境）

## 8. 评审边界

- 只读代码与规范，未运行真机上游。S1 的依据是 §4.1.3 的 MUST 与 `server.go:233/441` 的不一致，可在任意严格上游复现。
- `adapters/*.json` 未逐个核对（`token.clientAuth` 是否 basic、`profile.path` 是否指向信封）。若某适配器 `source=token` 且 `profile.path` 为空/解析失败，M9 会把整份兑换响应签进 id_token，风险再上一档——建议对每个内置适配器补一条"id_token 不含 access_token/refresh_token"的测试。
- 未评审：`/healthz` 的信息面（`server.go:79-100` 暴露 provider 列表与 inFlight，内网可接受）；反代头处理（无 `X-Forwarded-Proto` 推导，见 M10）。

## 处置记录（Lead）
| 编号 | 处置 | 回归 |
| --- | --- | --- |
| S1 | 换码改用网关自己的 callback（`s.callbackURL`），client 的 redirect_uri 只用于本地校验 | `TestUpstreamSeesTranslatedClientCredentials` 断言上游收到 `https://gw.example.com/tr_1/callback` |
| S2 | 接受：网关不做客户端认证，认证在上游；边界写进 README「安全边界」 | 文档 |
| S3/S4 | 接受：单副本设计，内存状态 + 每进程 ES384 | README「部署形态：单副本」 |
| M3 | state 校验先于会话消费 | `TestStateMismatchIsRejected` |
| M6 | 会话 cookie 改为按路由命名 | 现有授权流程测试 |
| M7 | refresh 令牌独立命名空间 `rt:`，不再当 bearer | `TestRefreshIsForwarded` |
| M5/H8 | 接受：PKCE 可选、scope 透传 | 文档 |
