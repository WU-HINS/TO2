# 安全评审（第三轮）：N1–N7 闭环复核 + 对抗尝试

> 范围：`oauth2-adapter/`（translate / oidc 两种形态、单副本内存实现）。
> 约束：**只新增本文档**，未修改任何 `.go` 文件。所有实验在 `/tmp/r3` 的仓库副本中进行（`r3_test.go` 可重放）。
>
> **目的**：① 判定第二轮 N1–N7 是否真闭环；② 用对抗视角找新面（限流绕过 / Sanitize 绕过 / redirect 绕过 / state-cookie 混淆 / 内存放大）；③ 只报新问题或仍未闭环的问题。

## 0. 结论

| 编号 | 第二轮判定 | 本轮复核 | 依据 |
|---|---|---|---|
| N1 限流键 | 高 | **未闭环**（最严重） | 键仍取 X-Forwarded-For **首段**；DEPLOY 的 nginx 片段用的是 `$proxy_add_x_forwarded_for`（**追加**语义），首段 = 攻击者自填。实测 burst=1 时 20/20 请求全部 302 |
| N2 桶表回收 | 高 | **闭环** ✅ | `Server.Sweep()` 调 `limiter.sweep()`（`server.go:81-85`），`main.go:89-92` 每分钟驱动；2 分钟空闲即回收 |
| N3 参数上限 | 中 | **闭环** ✅ | nonce / code_challenge_method 均纳入 2048（`server.go:184`），实测超长全部 400；`MaxHeaderBytes=64KiB`（`main.go:65`） |
| N4 日志/回调放大 | 中 | **闭环** ✅（1 条残余提示） | `/callback` 已进限流集合（`hardening.go:167-169`）；`error_description` 截断 200（`server.go:320-321`）。残余：`relay` 打日志的 `upstreamErrorText` 未截断（上游可控，非攻击者） |
| N5 Sanitize | 中 | **闭环** ✅（4 个变体穿透，需上游异常命名） | 递归 + 数组 + camelCase/混合大小写全部命中（`mapping.go:308-345`）；`token`/`code` 按设计放行 |
| N6 整站通配 | 中 | **未处理**（第二轮判"接受"，本轮复测仍成立） | `https://client.example.com`（无路径）时任意路径放行；现有测试把该行为固化 |
| N7 302 可缓存 | 中 | **闭环** ✅ | 两处 302 均带 `Cache-Control: no-store`（`server.go:258`、`:376`） |

**新增 2 条中危、2 条提示**：A1 `/userinfo` 不在限流范围（上游 1:1 放大），A2 会话表按条数封顶而单条可达 12.5 KB（单 IP 按默认速率即可压到 ~375 MiB，配合 N1 可到 ~2.4 GiB）。A3/A4 为提示。

> 因为存在新增中危，**本轮不能写"无新增严重/中危"**。若只按"N1–N7 是否闭环"看，结论是 5 闭环 / 2 未闭环；若按上线门槛看，N1 必须先处理。

**上线判断**：`translate` 与 `oidc` 都不宜在有公网入口、且反代按 DEPLOY 片段配置的情况下无条件上线 —— N1 使限流形同虚设，进而把 A2（内存）与第二轮 S1-2（驱逐合法会话）从"理论"变成"可执行"。若暂时接受，至少要让反代**替换** XFF（见 §4.1）并在告警上盯 RSS 与 `inFlight`。

## 1. 快照与方法

快照（2026-12-06T09:00Z 左右，`sha256[0:16]`）：

| 文件 | sha256[0:16] |
|---|---|
| config.go | `9abc1ba10116c53a` |
| hardening.go | `e113b903e7d65588` |
| redirect.go | `ada14a45d493d17c` |
| store.go | `60f99900efc2d052` |
| server.go | `98ceae33c898c8d2` |
| mapping.go | `509b8eae8f49a990` |
| main.go | `88cd6abdeb46a099` |
| docs/DEPLOY.md | `a2e8546381e69a82` |

方法：读修复点 → 在副本里 `go vet ./... && go test ./... -count=1`（基线全绿）→ 追加对抗用例（`TestR3*`）逐条实测。评审期间 `server.go` 又被加了"302 也带安全头"，与本轮结论无关。

## 2. N1–N7 逐条

### 2.1 N1 限流键 —— **未闭环**（本轮最高优先级）

**现状**：`hardening.go:88-104`

```go
if trustProxy {
    if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
        first := strings.TrimSpace(strings.Split(forwarded, ",")[0])   // 取首段
        if normalized := normalizeIP(first); normalized != "" { return normalized }
    }
}
```

**问题在组合**：`docs/DEPLOY.md:53` 的反代片段是

```nginx
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

`$proxy_add_x_forwarded_for` = **客户端自带的值 + ", " + 真实 IP**。于是首段永远是攻击者自己写的，限流桶键完全由攻击者决定。

**实测**（`rate=0.001, burst=1, TRUST_PROXY=1`）：

```
P1a 直接伪造 20 个不同 IP            → map[302:20]        全放行
P1b 伪造 + 尾部追加真实 IP（模拟 nginx）→ map[302:20]       全放行
P1c 对照：不带 XFF（固定 RemoteAddr）  → map[302:1 429:4]   正常限流
```

**并且"关掉 TRUST_PROXY"也不是安全的另一侧**：那时键退化为反代 IP，所有用户共享一个桶（100 突发），**任何人 100 个请求就能把全站打成 429**。也就是说：按 DEPLOY 的两种配法（开/关）各有一种完全不同的失效方式。

**为什么这次比第二轮更严重**：第二轮只是"限流键不对"，本轮把它和 A2/S1-2 串起来 —— 限流一旦可绕，`Store` 的 20 万条上限与驱逐逻辑就成了唯一的护栏。

**回归测试反而是共犯**：`forwarding_test.go:963` `TestTrustProxyUsesForwardedFor` 断言"3 个不同 XFF → 3 个不同桶、都返回 302"。这正是绕过行为，被写成了期望值。

**修复建议**（任一即可，推荐 1+3）：
1. 取**最后一段**（`strings.LastIndex` 后的那段）而不是首段 —— 那是最近的可信代理追加的；需同时要求 `ADAPTER_TRUST_PROXY=1` 只在该拓扑下开启；
2. 反代改为**替换**：`proxy_set_header X-Forwarded-For $remote_addr;`，或直接用 nginx `real_ip`（`set_real_ip_from` + `real_ip_header X-Forwarded-For` + `real_ip_recursive on`），网关侧再放宽；
3. 增加 `ADAPTER_TRUSTED_PROXY_HOPS`（默认 1），从右往左数第 N 段取键 —— Cloudflare/多级反代可用；
4. 把 `env.example:13` 的 `ADAPTER_TRUST_PROXY=1` 注释改成"仅在反代替换 XFF 时开启"，并把 `TestTrustProxyUsesForwardedFor` 的断言反转为"伪造首段不得产生新桶"。

### 2.2 N2 限流桶回收 —— 闭环 ✅

`Server.Sweep()`（`server.go:81-85`）先 `s.limiter.sweep()` 再 `s.store.Sweep()`；`main.go:89-92` 每分钟调用一次；`sweep()` 删除 `last` 早于 `now-2min` 的桶（`hardening.go:69-83`），且 `rl == nil` 时安全返回。`forwarding_test.go:990` 已覆盖。

### 2.3 N3 参数上限 / 头上限 —— 闭环 ✅

实测（`TestR3ParamCaps`，每个参数单独 3000 字符）：

```
nonce 400 / state 400 / client_id 400 / code_challenge 400 / code_challenge_method 400 / scope 400
```

`MaxHeaderBytes = 64 << 10`（`main.go:65`）与 `tooLong` 的 6 个取值点（`server.go:184`、`:294`、`:398`）都到位。

### 2.4 N4 日志与 callback 放大 —— 闭环 ✅（1 条残余）

- `/callback` 已进 `limitedByIP` 的 protected 集合（`hardening.go:167-169`）：`/token`、`*/authorize`、`*/callback`；
- `error_description` 只在日志里出现且截断 200（`server.go:320-321`），上游 `error` 截断 64；
- 残余（提示）：`relay` 的 `log.Printf("upstream error for %q: %s", routeID, mapping.upstreamErrorText(document))`（`server.go:543`）没有截断 —— 长度上限由 `maxUpstreamBody` 兜到 1 MiB，属于"上游可控"而非"攻击者可控"，且 `/token` 已限流。

### 2.5 N5 Sanitize —— 闭环 ✅（4 个变体穿透）

`mapping.go:308-345` 改为键名小写后匹配 + 递归处理 `map`/`[]any`。实测矩阵：

| 输入 | 结果 |
|---|---|
| `access_token` / 嵌套 map / 嵌套数组 | 剥掉 ✅ |
| `accessToken`、`Access_Token`、`clientSecret`、`authorization` | 剥掉 ✅ |
| `access-token`（连字符） | **穿透** |
| `"access_token "`（尾随空格） | **穿透** |
| 全角 `ａｃｃｅｓｓ＿ｔｏｋｅｎ` | **穿透** |
| `\u200baccess_token`（零宽前缀） | **穿透** |
| `token` / `code` | 放行（**按设计**，业务字段） |

判定：**闭环**。后 4 类要求上游用非常规键名才会触发，现实风险低；`token`/`code` 放行是第二轮已声明的取舍，此处只做记录。若要更稳，建议把匹配改成"归一化"（去 `_-`、去空白与零宽、NFKC）再查表，或直接改成白名单。

### 2.6 N6 整站通配 —— 未处理（仍按"接受"）

`TestR3OriginWildcard`：前缀写 `https://client.example.com`（不带路径）时，`/callback/x`、`/admin`、`/anything/at/all` 全部放行（`redirect.go:87-89`：`allowedPath == "/" → return true`）。DEPLOY 示例自带 `/callback/` 路径，属"配置写错才中"。第二轮判为"已有测试固化的既有行为"，本轮维持，**建议在 DEPLOY 里加一句"前缀必须写到路径，不要只写源"**。

### 2.7 N7 302 不可缓存 —— 闭环 ✅

`handleAuthorize`（`server.go:258`）与 `redirectToClient`（`:376`）都设 `Cache-Control: no-store`；本轮还新加了 `setSecurityHeaders`（评审期间），`TestRedirectsAreNotCacheable` 通过。

## 3. 对抗尝试矩阵

| 攻击面 | 尝试 | 结果 |
|---|---|---|
| 限流 · XFF 伪造 | 20 个自填 XFF（直接连） | **全部 302**，0 个 429 → 绕过 |
| 限流 · XFF 追加语义 | `"<spoof>, <real>"`（模拟 `$proxy_add_x_forwarded_for`） | **全部 302** → 绕过 |
| 限流 · 对照 | 不带 XFF | 1×302 + 4×429 → 限流本身工作正常 |
| 限流 · 键空间 | 500 个带端口 XFF / 500 个 garbage XFF | 各产生 **500 个桶**（A3） |
| 限流 · IPv6 | 同一 /64 内两个地址 | 共享桶 ✅（既有测试） |
| 限流 · 桶空闲重置 | burst=2，空闲 61s 后 | 仍只放 2 个 → 等价于正常补充，无额外窗口 ✅ |
| 限流 · 未保护端点 | 60 次 `/userinfo` | **0 个 429**（A1） |
| Sanitize · 嵌套 | `{a:{access_token}}`、`{a:[{refresh_token}]}` | 剥掉 ✅ |
| Sanitize · 大小写 | `accessToken` / `Access_Token` | 剥掉 ✅ |
| Sanitize · 分隔符/编码 | `access-token` / 尾空格 / 全角 / 零宽 | **穿透**（提示级，见 §2.5） |
| redirect · 走私 | `?next=//evil`、`#frag`、`..`、`%2e%2e`、`%2E%2E%2F`、`\\@evil` | 18/18 判定与期望一致 ✅ |
| redirect · 主机混淆 | `host.evil`、`user@evil`、`//host`、`javascript:`、`:8443` | 全部拒绝 ✅ |
| redirect · 整站通配 | 无路径前缀 | 任意路径放行（N6，既有行为） |
| state 混淆 | 先发伪造 state，再发正确 state | 400 → 302：**会话没有被烧掉** ✅ |
| cookie 混淆 | 用 tr_1 的 cookie 打 tr_2 回调 | 400，且原会话仍可用（302）✅ |
| 并发兑换 | 4 路并发同一会话回调 × 20 轮 | 每轮 ≤1 个赢家 ✅ |
| 内存放大 | 5 个参数全部顶到 2048B | 单会话 **~12.5 KiB**；20 万条 ≈ **2.4 GiB**（A2） |
| 上游放大 | 同一 token 连打 40 次 `/userinfo` | 上游被真实调用 **40 次**（A1） |

## 4. 新增问题

### A1【中】`/userinfo`（与 `/userdata`）不在限流范围：上游 1:1 无上限放大

**位置**：`hardening.go:167-169` 的 protected 集合只有 `/token`、`*/authorize`、`*/callback`；`handleUserInfo`（`server.go:645-729`）每次请求都同步转发一次上游 `profile.userInfo.url`，没有缓存（`pt:` 缓存只存在于"上游不发 token"的适配器形态）。

**实测**：拿到一个有效 `access_token` 后连打 40 次，返回 40 次 200，**上游 `/userinfo` 被调用 40 次**，全程没有 429。

**可利用性**：任何拿到令牌的终端用户（或被盗令牌的持有者）都能以自身带宽上限驱动运营方上游；网关既不限速也不缓存，等于把上游的配额/审计压力转嫁给第三方，并且流量看起来来自网关（便于甩锅）。上游响应最多 1 MiB，单次请求即可产生 1 MiB 响应体。**不涉及数据越权**（令牌仍是唯一凭据），所以定中不定高。

**修复**：把 `/userinfo`、`/userdata` 纳入 `limitedByIP`（给独立桶，例如 `key = ip + ":userinfo"` 且限值更宽），或按令牌做短期缓存（同一 token 的 userinfo 结果缓存 30–60s，顺带削减 1:1 放大）。

### A2【中】会话表按条数封顶、不按字节：单会话 12.5 KB，20 万条 ≈ 2.4 GiB

**位置**：`store.go:30` `storeMaxEntries = 200_000`；`Put` 满载时 `evictLocked()` 随机删一条（`store.go:46-52`）。每个 `sess:` 条目保存 `ClientID / ClientRedirect / ClientState / Nonce / CodeChallenge` 五个字符串，`tooLong` 只保证**每个** ≤ 2048 字节，对其总和不设限。

**实测**：

```
P6  20000 条最大体积会话: heap +238 MiB, ~12.5 KiB/条   （两次独立测量 12511 / 12515 B）
    外推到 200000 条: ~2.39 GiB
P6b 300 次最大参数 /authorize: ~10.1 KiB/会话
```

**可利用性**：
- 单 IP、**不限流绕过**、按文档默认 50/s：10 分钟 TTL × 50/s ≈ 3 万条 ≈ **375 MiB** 常驻；
- 配合 N1（伪造 XFF）：只受服务端吞吐限制，分钟级即可撞到 20 万条上限 → **~2.4 GiB**，并开始按 S1-2 的机制**随机驱逐合法会话/授权码**（用户掉线、code 失效）。
- 请求本身也要带 ~10 KB 参数，所以放大比不高，本质是"无上限保留 + 驱逐合法状态"，不是"小包打大内存"。

**修复**：
1. `sess:` 单独设限（例如 5 万条）且**只回收过期的**，满了返回 503 而不是驱逐别人的会话 —— 这是第二轮 S1-2 的最小改动建议，本轮仍是同一根因；
2. 给 `state/nonce/code_challenge` 单独设更低上限（512 足够），或只存 `sha256` 摘要（`state` 只用于等值比较，`nonce` 要回填进 id_token，可存原文但限长 128）；
3. 若坚持条数封顶，加 `runtime.ReadMemStats` 级的字节护栏与告警。

### A3【提示】XFF 非法段会制造无界桶键

`normalizeIP` 对无法 `ParseIP` 的输入**原样返回**（`hardening.go:108-119`），于是 `"203.0.113.9:8080"`、`"garbage-1"` 这类值各自成桶（实测 500/500）。它不改变"能不能绕"的结论（能），但会额外撑大桶表。建议解析失败时返回空串并回落到 `RemoteAddr`，或直接拒绝该请求。

### A4【提示】`at:` 命名空间无冲突检测：同一上游 token 会被后写者覆盖路由

`server.go:551-562` 以 `"at:"+token` 为键保存路由。若两条映射指向同一个上游（例如同一 provider 配了两次，或上游对不同用户返回同一个静态 token），后写入的 `RouteID` 会覆盖前者，之后 `/userinfo` 会把该 token 转发到**另一条映射的上游**。实测 `P8`：写两次后 `Get` 返回 `tr_2`。
当前适配器都是"一个 provider 一个映射"，实际触发需要刻意配置；建议 `Put` 前检测同名键且 `RouteID` 不同则拒绝并打 WARN。

## 5. 第二轮遗留、本轮未复测的点（未扩大，仅列名）

`__Host-` 前缀缺失（N8）、`/healthz` 暴露 `inFlight`（N9）、panic 恢复写两次响应（N10）、`ADAPTER_RATE_LIMIT=0` 静默关闭限流（N12）、静态比较非恒定时间（N13，32 字符随机值不可利用）、随机驱逐（N14，见 A2）、上游错误体逐字节回传（N15）、`/jwks.json` 标 `no-store`（N16）。这些与 N1–N7 无关，本轮未发现恶化。

## 6. 修复优先级

| 顺序 | 项 | 理由 |
|---|---|---|
| P0 | **N1**（XFF 取段 + 反代替换 XFF + 反转 `TestTrustProxyUsesForwardedFor`） | 它是 A2、S1-2 的可执行化前提；改法 3 行，收益最大 |
| P1 | **A1**（/userinfo 限流或短缓存） | 唯一把第三方（上游）拖进攻击面的点 |
| P1 | **A2 + S1-2**（`sess:` 独立限额、满了 503 不驱逐） | 内存与"踢掉合法会话"同源 |
| P2 | A3（解析失败回落）、A4（`at:` 冲突告警）、N6 文档提示、N15 日志截断 | 低风险、顺手 |

## 7. 复现

对抗用例全部在副本里：`cp -r oauth2-adapter /tmp/r3 && cp /tmp/r3_test.go /tmp/r3/` 后

```bash
export PATH=/tmp/go/bin:$PATH GOPATH=/tmp/gopath GOCACHE=/tmp/gocache
cd /tmp/r3 && go vet ./... && go test ./... -count=1          # 基线
go test -run TestR3 -v -count=1 ./...                        # 本轮对抗矩阵
```

N1 的最小手工复现（对已部署实例，反代按 DEPLOY 片段）：

```bash
# 1) 先确认限流本身在工作：不带 XFF 连打，应在约 100 次后出现 429
for i in $(seq 1 120); do
  curl -s -o /dev/null -w '%{http_code}\n' \
    "https://gw.example.com/afdian/authorize?response_type=code&client_id=x&redirect_uri=$REDIRECT"
done | sort | uniq -c          # 期望看到大量 429

# 2) 每次换一个伪造首段，应当全部 302 —— 限流被绕过
for i in $(seq 1 120); do
  curl -s -o /dev/null -w '%{http_code}\n' -H "X-Forwarded-For: 198.51.100.$((i%250))" \
    "https://gw.example.com/afdian/authorize?response_type=code&client_id=x&redirect_uri=$REDIRECT"
done | sort | uniq -c          # 实测：302 × 120，无 429
```

## 8. 局限

- 未做 TLS/HTTP2 层、多副本、真实 nginx 拓扑下的端到端验证；N1 的结论基于"`$proxy_add_x_forwarded_for` 是追加语义"这一 nginx 常识 + 代码取首段的事实，两者都已在文本中给出出处。
- 未做 JSON 解析模糊测试、上游响应体畸形测试（`maxUpstreamBody` 与 `json.Unmarshal` 的边界沿用第二轮结论）。
- 内存数字为单次测量（20k 条目外推），量级可信，绝对值随 Go 版本/allocator 浮动。
