# 安全评审：oauth2-adapter（无凭据翻译层）

评审对象：`oauth2-adapter/`（Go，module `oauth2adapter`）
评审范围：开放中继、回调白名单、内存 DoS、cookie/CSRF、日志注入、SSRF、ES384 临时密钥、令牌泄漏。
约束：本评审**不修改任何 .go 文件**；结论只针对下表快照。

## 0. 结论

**translate 模式（当前内置 `afdian` 的唯一形态）在「单副本 + 反代限速 + 仅中间件可访问」前提下可上线；
`mode=oidc` 目前不可上线。**

三条硬阻断（按严重度）：

| # | 级别 | 一句话 |
|---|---|---|
| S1-1 | **严重** | `alg=ES384` 却用 SHA-256 摘要签名，合规 RP（jose/Logto/oidc-client）**必然拒绝**该 id_token；`go test` 全绿是因为该缺陷被 `t.Skip` 吞掉 |
| S1-2 | **高** | 200k 内存上限的驱逐策略是「全局锁内全表扫描 + 随机删 10%」，未认证请求可把网关打成**定向驱逐 + 吞吐塌陷** |
| S1-3 | **高** | `mode=oidc` + `profile.source=token` + 未声明 `profile.path` 时，**上游 access_token/refresh_token 会被写进 id_token 的 claims** |

关于「是否会被当成开放中继」，精确回答（详见 S2-4）：

- **不能匿名当令牌转发器**：`/token` 的两个 grant 都要求先有本地状态（`code:` / `at:`），攻击者无法凭空 POST 任意表单让网关代发。
- **能当开放授权入口**：`/{id}/authorize` 对调用方**零认证、零限速**，只校验 `redirect_uri` 白名单。任何人可驱动完整登录流程，并让最终 `code` 落到白名单里的中间件回调上。
- **凭据一旦流转就完全由调用方控制**：`client_id`/`client_secret` 只做「非空」校验，原样转给上游，上游错误体逐字节回传 → 单次 oracle。

## 1. 评审快照

并发开发中，文件在本评审期间仍被修改，以下为取证时点的 `sha256` 前 8 位（2026-12-06T08:20Z）：

| 文件 | sha256[0:8] |
|---|---|
| config.go | e5dbc2f7 |
| mapping.go | 2761c9d8 |
| server.go | 9c8f339a |
| signing.go | d0b8e86a |
| redirect.go | 881ad24c |
| store.go | e3b38a2f |
| main.go | 212c89e3 |
| adapters/afdian.json | 92a5a014 |

`go vet ./...` 干净；`go test ./... -count=1` 通过（**注意：S1-1 是被 `review_test.go:940` 的 `t.Skipf` 转成 SKIP 才通过的**，绿色不代表 OIDC 可用）。

行号均以该快照为准，函数名优先于行号。

## 2. 发现

### S1-1【严重】ES384 用 SHA-256 摘要签名 —— OIDC 模式功能性失效

**位置**：`signing.go` 的 `(*signer).sign`：`digest := sha256.Sum256([]byte(input))`，随后同一个 `digest[:]` 分别喂给 `rsa.SignPKCS1v15(..., crypto.SHA256, ...)` 和 `ecdsa.Sign`。

**事实（RFC 7518 §3.4）**：`ES384` 的定义是 **P-384 + SHA-384**；`ES256` 才是 SHA-256。当前实现对 P-384 密钥签的是 SHA-256 摘要，而 JWT header 与 `jwks.json` 都声明 `alg=ES384`。

**前提**：任一对映射声明 `mode: "oidc"`（`cfg.HasOIDC()` 为真才生成 signer）。当前内置 `afdian` 无 `mode` 字段 → 默认 translate → 现状不触发。

**可利用性**：不是"被攻击"，是**必然失败**：
- 合规校验器按 `alg` 选 SHA-384 算摘要 → `ecdsa.Verify` 恒定失败 → 下游登录 100% 报错。属可用性事故，不是静默绕过。
- **风险的是"绕过"方向**：运维若被此错误卡住，通常会去下游放宽校验（自定义 JWT 解析、跳过 `alg` 校验、改用 SHA-256 手验）。一旦如此，`alg` 与实际摘要脱钩，`alg` confusion 类攻击面重新打开。
- 现有测试之所以过关：`forwarding_test.go` 的 `verifyJWT` 只覆盖 ES256 路径（`newEnv` 注入的 signer 是 P-256），`TestEphemeralSignerIsFreshPerBoot` **只校验签名长度 96 字节，不校验签名有效性** —— 正好是"长度对、摘要错"能溜过去的口子。

**建议**：抽一个 `digestFor(alg string) ([]byte, crypto.Hash)`：`RS256` → `sha256.Sum256` + `crypto.SHA256`（RSA 分支必须带 hash 常量），`ES256` → `sha256.Sum256`，`ES384` → `sha512.Sum384`（ECDSA 分支只吃摘要本身，不带常量）。同时把 `TestReviewOIDCSignatureIsES384` 里的 `t.Skipf` 改成 `t.Fatalf`（修好后自然通过，回归即报警）。

### S1-2【高】内存上限的驱逐策略：全局锁内全表扫描 + 随机淘汰合法状态

**位置**：`store.go` 的 `Put` / `evictLocked`（`var storeMaxEntries = 200_000`）。

上限本身方向正确（此前无上限），但实现带来三个新问题：

1. **锁内 O(n)**：`len(s.m) >= storeMaxEntries` 时，每次 `Put` 先完整遍历一次找过期项，仍满则再遍历删 ~10%。`s.mu` 是**全进程唯一锁**，`/token`、`/userinfo`、`/callback` 全排它。估算 [估算]：20 万条 Go map 迭代 ≈ 15–30 ns/条，两趟 ≈ 4–8 ms → 满载后整进程吞吐上限被压到 **约 125–250 req/s**。
2. **驱逐是随机的**：`for key := range s.m` 顺序不确定，删掉的可能是**别人正在用的** `sess:` / `code:` / `at:`。这不是"清缓存"，是把合法用户踢下线。
3. **三类状态同一个池**：会话（10 min）、一次性 code（2 min）、令牌路由（access 10 min / refresh **30 天**）。长期驻留的 refresh 路由会被短命会话挤出。

**前提**：`/{id}/authorize` 未认证即可写入一条 `sess:`。填充 200k 只需 200k 次 ~120 字节的 GET。

**可利用性（高，低成本可用性攻击）**：
- 单条 `GET /{id}/authorize?response_type=code&client_id=x&redirect_uri=<任一白名单URI>` 就占一格；不需要 cookie、不需要上游。
- **可分布式**：任意第三方页面用 `<img>` 批量指向该 URL 即可（子资源请求不携带 cookie，但服务端照样建 entry），天然绕过按 IP 的限速。
- 达到上限后每个请求都触发 10% 随机淘汰 → 持续运行即持续踢人；refresh 路由被淘汰 → `/token` 的 refresh grant 返回 `invalid_grant: unknown refresh token` → **全体用户被迫重登**。
- `/healthz` 的 `inFlight` 正好让攻击者看到"是否已顶到上限"，形成闭环。

**建议**（不必改结构，改淘汰算法即可）：
- 每次 `Put` 最多淘汰**常数条**（如 8 条，随机起点，遇过期优先删），避免 O(n)。
- 按前缀分池并各自限额：`sess:` 用固定槽位/环形缓冲，满了直接拒新会话（503 `temporarily_unavailable`），**不要**挤掉已有会话；`code:` 短 TTL 天然有界；`at:` 单独限额。
- refresh 路由若必须保 30 天，就不能和 10 分钟会话共享淘汰策略。
- 给 `/authorize` 加总并发上限 + 每 IP 令牌桶（nginx `limit_req`，见 S2-4）。

### S1-3【高】id_token 可能携带上游 access_token / refresh_token

**位置**：`server.go` 的 `wrapIDToken` → `mapping.ProfileFromToken(document)` → `mapping.CleanData(profile)`。

**链条**：
1. `ProfileFromToken` 在 `Profile.Path == ""` 时**直接返回整个上游令牌文档**；
2. `CleanData` 把输入对象的**每一个键**复制进 `out`，只额外补 `sub`；
3. `wrapIDToken` 把 `out` 当 claims 签名 → `access_token` / `refresh_token` / `expires_in` 以 base64url 明文躺在 id_token 载荷里。

**前提**：`mode: "oidc"` **且** `profile.source: "token"` **且** 未写 `profile.path`（或 `path` 指向含令牌的那一层）。`Validate()` 只强制 `fields.sub`，**不要求** `path` —— 这份配置能正常启动、正常换码、正常签发。

**可利用性**：id_token 是给 RP 的，且通常会被 RP 写日志、放进前端存储、存进会话表；任何拿到它的一方（RP、RP 的日志系统、浏览器扩展、错误上报平台）都直接读到**可用的上游 refresh_token**（30 天有效）。这比"绕过一个校验"严重，因为它是长期凭据外泄。当前内置 `afdian` 写了 `path: "data"` 且非 oidc，现状不触发。

**建议**（两者都做）：
- `Validate()`：`profile.source == "token"` 时强制 `profile.path != ""`（启动即失败，符合项目"早失败"原则）。
- `wrapIDToken`：签名前剥离 `access_token`/`refresh_token`/`id_token`/`token_type`/`expires_in`/`scope`（黑名单只放在 wrap 里，别动 `/userinfo` 的透传语义）。

### S2-4【中】开放中继判定：不是令牌中继，是开放授权入口 + 凭据透传 oracle

**事实**
- `handleAuthorize`：不校验任何调用方凭据；`client_id` 只要非空；`scope` **由调用方覆盖**适配器默认值（`query.Get("scope")` 优先于 `Authorize.Scope`）；只有 `redirect_uri` 走白名单。
- `handleToken`：`extractClientCredentials` 仅要求 `id != "" && secret != ""`，**不校验真伪**（上游校验）。
- 两个 grant 的前置：authorization_code 需本地 `code:` 命中；refresh_token 需本地 `at:` 命中。

**判定**
- **不能**匿名当"任意转发器"：没有本地状态就走不到 `mapping.Exchange`，所以拿不到"攻击者随便 POST 一个表单、网关替我打上游"的能力。这点比典型开放中继好。
- **能**当"开放授权入口"：任何人都能发起授权、拿到回到白名单回调的 `code`。真正的把关全部落在下层中间件（Logto）自己的 `state` 上 —— 网关侧没有 CSRF 防护（见 S3-10），**login-CSRF 的防线完全在下游**。
- **凭据透传是单次 oracle**：拿到一次自己的 `code` 后，可以带任意 `client_id`/`secret` 去换码；网关把这对凭据原样 POST 给上游，并把上游响应（**含错误体**）逐字节回给调用方。code 一次性 + 2 分钟，爆破不划算，但错误体透传仍会泄漏上游实现细节。
- **放大面**：`/token` 无并发上限、无限速，上游 `http.Client{Timeout: 8s}`；一次请求 = 一条对外连接挂 8 秒。拿到 code 的一方可低成本占用 FD 并向上游制造连接压力；上游看到的源 IP 是**网关的**，于是上游对网关 IP 的限流/白名单被整条链路共享。

**前提**：网关可从公网直达。`docs/DEPLOY.md` 的 nginx 示例**把 `/token`、`/userinfo`、`/healthz` 直接挂到 443** → 默认部署就是公网暴露。

**建议**：运维层面收口（不必新增认证，否则破坏"无凭据"设计）：`allow 10.0.0.0/8; deny all;` + `limit_req_zone $binary_remote_addr zone=gw:10m rate=20r/s;` + `limit_conn gw 50;`。若必须公网可达，给 `/authorize` 与 `/token` 加共享密钥头（`X-Adapter-Key`，mTLS 更好），并在 README 写清"公网暴露 = 不设防"。

### S2-5【中】回调白名单：本身抗绕过，但"允许得太宽"

**已实测拒绝**（`forwarding_test.go:421 TestRedirectAllowlist` 通过，佐证下列分支有效）：

| 攻击形态 | 结果 | 机制 |
|---|---|---|
| `https://client.example.com.evil/cb/x` | 拒绝 | `normalizedHost` 精确比较 Hostname |
| `https://client.example.com/cb/../admin` | 拒绝 | `hasDotSegment` 在**解码后**的 `parsed.Path` 上判定，`%2e%2e` 也逃不掉 |
| `http://client.example.com/cb/x` | 拒绝 | scheme 必须相等（`ToLower` 比较），无降级 |
| 大小写主机 / 默认端口 | 正确处理 | `ToLower(Hostname())` + 443/80 归一化 |
| `https://u:p@host/cb`（userinfo） | 拒绝 | `parsed.User != nil` |
| 带 `#fragment` | 拒绝 | `parsed.Fragment != ""` |
| `//evil.com/cb`（协议相对） | 拒绝 | `Scheme == ""` |

**剩余缺口（三条，都是"配置即风险"而非算法漏洞）**：

1. **查询串不参与比较**：`redirectMatches` 只看 scheme/host/path。`https://client.example.com/cb?next=https://evil` 会被放行，而 `redirectToClient` 保留原有 query 再追加 `code`。下游回调若把 `next` 之类的参数当跳转目标，就形成**白名单内 → 站外**的开放重定向链。建议：白名单条目禁止携带 query（启动期校验），或匹配时要求 `request.RawQuery == ""`。
2. **前缀不含路径 = 该主机全路径通配**：`path.Clean("/" + "")` == `"/"` → `allowedPath == "/"` 时直接 `return true`。写 `ADAPTER_REDIRECT_PREFIXES=https://logto.example.com`（少了 `/callback`）就放开了整站。建议：启动期对"只有 origin 没有 path"的条目打 WARN 或直接拒绝。
3. **scheme 未限制**：`parseRedirect` 注释写 "accepts only absolute https/http URLs"，代码里**没有任何 scheme 白名单**。`myapp://cb`、`ftp://h/cb` 都能通过 `parseRedirect`；只因 `redirectMatches` 要求与白名单 scheme 相等才未被放大。运维一旦把自定义 scheme 写进白名单（移动端很常见），注释承诺的约束就不存在。建议显式限定 http/https 并同步修正注释。

**未发现**：host 大小写 / 尾点 / IDN 同形字绕过（`normalizedHost` 不做 Unicode 归一化，但精确比较是**失败关闭**的，无法借此放行）。

### S2-6【中】200k 上限只限条数，不限**每条的字节数**

`authorizeSession` 的 `ClientID`/`ClientState`/`Nonce`/`CodeChallenge`/`ClientRedirect` 全部来自 query，**无长度上限**；`http.Server` 也没设 `MaxHeaderBytes`（默认 1 MB）。

- 估算 [估算]：正常一条 ≈ 250–400 B（key 37 B + 结构体 ≈ 144 B + 各自字符串 + map 桶摊还）；200k 条 ≈ **70 MB**。
- 一条带 1 KB `client_id` 的会话 ≈ 1.35 KB → 200k 条 ≈ **270 MB**；上限只写在条目数上，字节数随请求大小线性放大。
- `/token` 有 `MaxBytesReader(8 KiB)`，`/authorize` 没有等价物。

建议：`client_id ≤ 256`、`state ≤ 512`、`nonce ≤ 256`、`code_challenge ≤ 128`、`redirect_uri ≤ 2048`、`scope ≤ 1024`，超限 400；`http.Server.MaxHeaderBytes = 16 << 10`。

### S2-7【中】上游重定向被跟随：client_secret 可被重放，Bearer 可被改道

**位置**：`mapping.go` 的 `m.http = &http.Client{Timeout: 8 * time.Second}` —— **没有 `CheckRedirect`**（默认最多 10 跳）。

- `m.post` 用 `strings.NewReader(form.Encode())`，`http.NewRequestWithContext` 会为 `*strings.Reader` 自动设置 `GetBody`，因此 **307/308 会带完整 body 重发** —— body 里默认就是 `client_id`/`client_secret`（`clientAuth=body` 是默认值）。上游一次 3xx 就能把 client_secret 引到任意主机。
- `m.UserInfo` 的 GET 跟随重定向时，Go 只在不同**域**时剥掉 `Authorization`；跳到 `sub.upstream.example` 会保留 Bearer。上游若把 userinfo 指向子域/CDN（常见），令牌就多经一手。

**前提**：上游返回 3xx —— 上游被入侵、域名被劫持、`ADAPTER_MAPPINGS` 写错（把 token URL 写成网页登录页），或上游自身有开放重定向。

**可利用性**：中。不是零前提，但代价极低、收益是**长期客户端密钥**。

建议：两个 client 都设 `CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }`；需要跳转的上游应在映射里直接写最终地址。

### S3-8【低】`at:` 命名空间混用：refresh_token 会被当 Bearer 送到 userinfo

`relay` 用同一前缀存两类令牌：access_token 走 `at:<token>`（短 TTL），refresh_token 也走 `at:<refresh>`（30 天）。而 `handleUserInfo` 只要在 `at:` 里命中，就把该字符串当 `Authorization: Bearer` 转发给上游 userinfo。

于是**把 refresh_token 当 access_token 打 `/userinfo`** 会被接受并转发：上游必然 401，但 **refresh_token 已经离开网关，进了上游的访问日志**。

**前提**：攻击者持有自己的 refresh_token（他自己就有）。**可利用性**：低（自伤为主），但违反"令牌只出现在该出现的端点"的最小暴露原则，并给上游日志留下长期凭据。

建议：`rt:` / `at:` 分开，`/userinfo` 只认 `at:`。

### S3-9【低】cookie 与 issuer 默认值的耦合

现状（`handleAuthorize`）：`HttpOnly: true` ✅、`SameSite: Lax` ✅（**必须 Lax**：上游回调是跨站顶层 GET 导航，Strict 会丢 cookie；这里选对了）、`MaxAge: 600` 与 10 分钟会话 TTL 一致 ✅、无 `Domain` ✅。

问题在 `Secure: strings.HasPrefix(s.cfg.Issuer, "https://")`：

- `ADAPTER_ISSUER` 未设置时 `defaultIssuer` 给 `http://localhost:8080` → cookie **无 Secure**；同一份 issuer 还被写进 `iss` claim 和 `callbackURL`。
- 后果链：cookie 可经明文泄漏；`iss` 变成 loopback 值 → 合规 OIDC 客户端拒绝（好事），但**只校验 `aud` 不校验 `iss` 的宽松校验器会接受**一个 loopback issuer 的 id_token。
- 另：cookie 无 `__Host-` 前缀；`Path=/` 意味着若网关与攻击者可控子域同站，存在 cookie tossing 面（影响低：session 值每次 `/authorize` 都会被覆盖）。

建议：`cfg.HasOIDC()` 为真时 issuer 必须以 `https://` 开头，否则 `log.Fatalf`（目前只有 WARN，且该 WARN 允许 http 只要串里含 "localhost"）。

### S3-10【低】`/callback` 先消费再校验 state：一次点击可销毁他人登录

`handleCallback` 顺序是 `Get` → 类型/路由检查 → **`Take`（删除会话）** → 才比对 `state`。

任何跨站**顶层导航**（`<a>` 点击、`location.href`）指向 `/{id}/callback?state=x` 都会把受害者进行中的会话删掉，返回 `state mismatch`，用户重来一次。

- Lax 帮了忙：`<img>` / `fetch` 这类子资源请求**不携带** cookie，不能静默触发，必须骗一次点击 → 严重度低。
- 但"先 Take 后验"是反模式，修复成本一行。

建议：先比 `state` 再 `Take`；或统一外层错误码，避免区分"state 错"与"会话已用"给攻击者做状态区分。

### S3-11【低】日志注入：控制字符已收口，长度没有

- `handleCallback` 的错误分支现在是 `log.Printf("provider %q returned error=%q description=%q", ...)` —— `%q` 会把 `\n`/`\r`/`\x1b` 转义成字面量，**伪造日志行与 ANSI 注入已被堵住**（此前是 `%s` 裸拼）。这条判定为已修。
- 残留：`%q` 不截断。`error_description` 来自攻击者可控 query，`MaxHeaderBytes` 默认 1 MB、`/callback` 无 `MaxBytesReader`、无限速 → 单请求可写 ~1 MB 日志（转义后更长），可做**日志放大 / 磁盘打满**。
- `relay` 的 `status >= 400` 分支仍用 `%s` 拼 `mapping.upstreamErrorText(document)`（上游控制）。上游被入侵时可注入换行 —— 前提是上游已失守，故低。
- **同一分支还把上游错误体逐字节回给调用方**：`writeJSON(w, status, document)`。`mapping.go` 注释 `// ... for the log (never for the response body)` 只对 `upstreamErrorText` 成立，对 `relay` 不成立 —— 注释与行为不一致，易让后续维护者误判。建议改成白名单 `{error, error_description}` 输出。

**响应头注入不成立（已验证安全）**：`http.Redirect` 的 `Location` 与 `writeJSON` 的 body 都经 Go 的 header 清洗（`\r`/`\n` → 空格）与 JSON 编码，`state`/`code` 里的 CRLF 不会变成新头。

### S3-12【低】SSRF：当前无请求可控 URL，但配置面没有护栏

**结论：不存在来自 HTTP 请求的 SSRF。**

- `AuthorizationURL` 的 base、`Token.URL`、`Profile.UserInfo.URL` 全部来自内置 `adapters/*.json` 或 `ADAPTER_MAPPINGS`；请求只能往 query 塞 `client_id`/`redirect_uri`/`scope`/`state`/`nonce`，**没有一个参数会变成目标主机**。
- `callbackURL` 用 `cfg.Issuer`（部署值）。

**配置面残留**：
1. `expandEnv` 对内置 adapter JSON 做 `os.Expand` → 环境变量可注入 URL 片段。环境被控时 URL 即被控（属于"配置即信任"，但应写进威胁模型）。
2. `Validate()` 只查 `!= ""`，**不校验 URL 可解析性、不校验 scheme**。`authorize.url` 写坏时错误在首个请求才暴露，且 `err.Error()` 被写进 502 响应体（`handleAuthorize` 的 `writeOAuthError(..., err.Error())`）→ 泄漏内部配置字符串。

建议：`Validate()` 里 `url.Parse` 一次并要求 https（或显式 `allowInsecure`）；502 响应体不要带 `err.Error()`。

### S3-13【低】ES384 临时密钥：kid 轮换、重启窗口、多副本

**事实**：`newEphemeralSigner` 每次启动生成 P-384 + `kid = "adapter-" + 8 字符随机`；`jwks()` **只发布当前一把**；不落盘。

- **kid 每次变化对客户端缓存的影响：方向是对的**。kid 变了，规范 RP 在 `kid` 未命中时会重拉 JWKS，不会卡在旧缓存 —— 比"固定 kid + 轮换密钥"安全。
- **但 JWKS 被标了 `Cache-Control: no-store`**（`writeJSON` 对所有响应统一加）。这与上一条互相抵消：尊重 no-store 的客户端**每次校验都回源**；重启后全网 RP 同时回源，尖峰打在网关自己身上。建议 JWKS 单独用 `public, max-age=300`，其余响应保持 `no-store`。
- **重启窗口**：没有旧密钥宽限期。重启前后各 1 个 JWKS 缓存周期的在途 id_token 一律 `kid not found`。因为 `exp` 只有 5 分钟、id_token 只在登录那一刻用，**实际可接受**；但 systemd `Restart=always` + 崩溃循环会放大成持续登录失败。
- **多副本：硬阻断**。每副本各有一把密钥、各自只发布自己那把 → RP 用 A 的 JWKS 验 B 签的 token，**约 50% 失败**。README/DEPLOY 已声明"单副本"，属**已知限制而非缺陷**，但必须进上线检查单：负载均衡后面只能挂一个实例（粘性会话也救不了 JWKS 拉取）。
- 密钥安全本身没问题：P-384 由 `crypto/rand` 生成，仅存内存，`TestEphemeralSignerIsFreshPerBoot` 断言不落盘。

**若要多副本**，最小改动是"双密钥 JWKS + 密钥来自环境变量/文件"，而不是加 Redis。

### S4-14【信息】`/healthz` 的侦察与观测价值

返回 `ok`、`inFlight`（= `store.Len()`）、provider id 全表及 started 状态。无令牌、无配置泄漏，但：泄漏**部署拓扑**（有哪些 provider、是否 oidc）；`inFlight` 让攻击者精确判断 S1-2 的填充进度并维持"满载驱逐"状态。建议 `inFlight` 改粗粒度分桶（`<1k / <10k / <100k / full`）或移到仅内网可达的 `/metrics`。

### S4-15【信息】`Ready()` 恒真：README 承诺的"未配密钥不启动"不存在

`mapping.go`：`func (m *Mapping) Ready() (bool, string) { return true, "" }`。

于是 `handleAuthorize` 里那段 503 `temporarily_unavailable` + `log.Printf("provider %q not started: %s")` 是**不可达代码**。而 `README.md` 写「启用靠环境变量：`AFDIAN_CLIENT_ID` / `AFDIAN_CLIENT_SECRET` 填了即启动，没填就是"已注册未启动"」、`DEPLOY.md` 写「缺上游密钥的映射只注册不启动」—— `config.go` 里根本没有读这两个变量的代码（只有 `ADAPTER_*` 与 `expandEnv`）。

安全含义：**内置适配器一经编译即永远在线，没有服务端启用/禁用开关**。运维按文档以为某 provider 是关的，实际 `/{id}/authorize` 照常 302 到上游。建议要么实现 `Ready()`，要么把文档改成"所有内置适配器恒可用"。

## 3. 复现要点

```bash
# S1-2：单条未认证请求即占一格（不需要 cookie）
for i in $(seq 1 1000); do
  curl -s -o /dev/null "http://HOST:8080/afdian/authorize?response_type=code&client_id=x&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2F$i"
done
curl -s http://HOST:8080/healthz | head -c 200   # 观察 inFlight 线性增长

# S2-5：查询串不参与白名单比较（应被拒却放行 → 302）
curl -si "http://HOST:8080/afdian/authorize?response_type=code&client_id=x&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2F%3Fnext%3Dhttps%3A%2F%2Fevil" | head -3

# S2-6：超长 client_id 仍被接受并入库
curl -si "http://HOST:8080/afdian/authorize?response_type=code&client_id=$(head -c 4000 /dev/zero | tr '\\0' a)&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2F" | head -3

# S1-1：拿一个 id_token，用 SHA-384 验签名（必然失败）、用 SHA-256 验（必然成功）
#   → 证明 alg 与摘要不一致。见 review_test.go:940 的 t.Skip 分支。
```

## 4. 修复优先级

| 顺序 | 项 | 改动量 | 阻断上线 |
|---|---|---|---|
| 1 | S1-1 摘要按 alg 选择 | ~10 行 | **是**（oidc） |
| 2 | S1-3 强制 profile.path / 剥离令牌字段 | ~10 行 | **是**（oidc） |
| 3 | S1-2 驱逐改常数条、分池限额 | ~40 行 | 是（公网暴露时） |
| 4 | S2-7 拒绝上游重定向 | 2 行 | 建议 |
| 5 | S2-5 query 不许进白名单；scheme 限 http(s) | ~15 行 | 建议 |
| 6 | S2-6 字段长度上限 + MaxHeaderBytes | ~15 行 | 建议 |
| 7 | S3-9 oidc 模式强制 https issuer | ~5 行 | 建议 |
| 8 | S3-10 先验 state 再 Take | 3 行 | 否 |
| 9 | S3-13 JWKS 短缓存而非 no-store | 3 行 | 否 |
| 10 | S4-15 Ready() 或改文档 | 择一 | 否 |

## 5. 上线判定

| 形态 | 判定 | 前置条件 |
|---|---|---|
| translate（当前内置 afdian，默认） | **可上线** | 单副本；反代限速 + 来源网段收口（S2-4）；S1-2 至少改常数驱逐；S2-6 字段上限 |
| oidc | **不可上线** | 必须先修 S1-1（阻断）；修 S1-3；确认单副本；JWKS 缓存策略（S3-13） |

## 6. 未覆盖

- 上游真实行为（ifdian.net 的错误体形状、`expires_in` 类型、是否回显参数）—— 离线环境无法探测。
- `Dockerfile`/`Makefile`/`scripts/run-local.sh` 的构建链路与供应链面。
- 中间件（Logto）侧 `oauth2` 连接器如何校验 `state`/`nonce` —— S2-4 的 login-CSRF 结论**依赖**它做了校验。
- 并发/内存数字均为静态估算，未做压测。

---
评审：sec-audit-2 · 快照 2026-12-06T08:20Z · 未修改任何 `.go` 文件

## 处置记录（Lead）
| 编号 | 处置 | 回归 |
| --- | --- | --- |
| S1-1 | ES384 改用 SHA-384 摘要（`sha512.Sum384`） | reviewer `review_test.go` 验签用例由 SKIP 变 PASS |
| S1-2 | 驱逐改为 O(1) 单条，锁内不再全表扫描 | `TestStoreIsBounded` |
| S1-3 | 增加递归 `Sanitize`（凭据键永不进 id_token/userdata），并禁止 `mode=oidc + source=token` 缺 `path` | `TestOIDCTokenSourceNeedsPath` |
| 查询串走私 | redirect_uri 含 query 直接拒绝 | `TestRedirectRejectsQueryAndPlainHTTP` |
| scheme 未限制 | 只允许 https；http 仅限 loopback | 同上 |
| userinfo 401→502 | 上游 4xx 原样转发 | reviewer R-2 用例由 SKIP 变 PASS |
