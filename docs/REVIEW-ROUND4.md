# 安全评审（第四轮）：N1 / A1 / A2 复验与收敛判断

> 范围：`oauth2-adapter/`。约束：**只新增本文档**，未修改任何 `.go` 文件。
> 本轮只做一件事：确认第三轮遗留的 N1、A1、A2 是否真闭环，并给出收敛判断。
> 实验在 `/tmp/r4` 的仓库副本中进行（`r4_test.go`、`r4b_test.go` 可重放）。

## 0. 结论

| 项 | 第三轮判定 | 本轮复验 | 关键证据 |
|---|---|---|---|
| **N1** 限流键取 XFF 段 | 未闭环（取首段，可伪造） | **闭环** ✅ | 实现改为取**最后一段**（`hardening.go:88-99`）。append 语义下「伪造首段 + 真实 IP 在后」：**1×302 + 5×429**（第三轮同手法 20/20 全部放行）；replace 语义单值重复 4 次：**1×302 + 3×429**；换真实 IP 立即获得新桶 |
| **A1** `/userinfo` 未限流 | 未闭环（中） | **闭环** ✅ | `/userinfo`、`/userdata` 已进 protected 集合（`hardening.go:173-177`）。burst=2 实测：userinfo#1=401、#2=401、#3=**429**、userdata=**429** |
| **A2** 缓存 profile 无上限 | 未闭环（中） | **闭环** ✅（profile 侧） | `server.go:583-589` 在 `Put` 前 `json.Marshal` 并比对 `maxCachedProfile = 16<<10`（`hardening.go:128-129`）。实测 15 000 B / 16 300 B → 200 且 store +1；17 000 B / 100 000 B → **502 且 store 不增** |

**本轮无新增严重/中危，评审收敛。**（15 条提示级观察，见 `3；其中 1 条是第三轮 A2 的会话侧残余，属**已知遗留**而非新增，见 `3.2。）

> 收敛的含义需要精确：N1/A1/A2 三个修复点全部按预期生效，且未发现新的可利用面。仍开着的两件事都不是"新增缺陷"——① TRUST_PROXY 的**部署前提**没有在文档里写足（`3.1）；② 第三轮 A2 的**会话表内存侧**（`sess:` 每条 ~12.5 KiB）本轮未动（`3.2），建议单独立项而不是堆进本轮结论。

## 1. 快照与方法

快照（`sha256[0:16]`）：

| 文件 | sha256[0:16] |
|---|---|
| hardening.go | `9b65d316798d6cfa` |
| server.go | `aedd1e9a6d9f3458` |
| store.go | `60f99900efc2d052` |
| mapping.go | `509b8eae8f49a990` |
| config.go | `9abc1ba10116c53a` |
| main.go | `88cd6abdeb46a099` |
| docs/DEPLOY.md | `db3de7f1b15c11db` |

方法：读修复点 → 副本内 `go vet ./... && go test ./... -count=1`（基线全绿）→ 追加 `TestR4*` 对抗用例复现第三轮的攻击手法。

## 2. 逐项复验

### 2.1 N1 —— 闭环（在 DEPLOY 的两种反代语义下都成立）

**实现**（`hardening.go:88-99`）：

```go
parts := strings.Split(forwarded, ",")
last := strings.TrimSpace(parts[len(parts)-1])   // 取最后一段，而不是首段
if normalized := normalizeIP(last); normalized != "" { return normalized }
```

**复现第三轮的攻击**（`rate=0.001, burst=1, TRUST_PROXY=1`）：

```
N1a append 语义「198.51.100.i, 203.0.113.7」×6  → map[302:1 429:5]     ← 第三轮是 302:20
N1b 换真实 IP「..., 203.0.113.8」×3             → map[302:1 429:2]     ← 换 IP 才换桶，正确
N1c replace 语义单值「203.0.113.7」×4           → map[302:1 429:3]
N1f 不带 XFF（回落 RemoteAddr）×3               → map[302:1 429:2]
```

三种文档化部署形态（`$remote_addr` 替换、`$proxy_add_x_forwarded_for` 追加、无 XFF）都已收敛到"按真实对端计数"。DEPLOY（`:52-54`）也已改成 `$remote_addr` 并写明"若保留 `_add_`，网关会取最后一段"。

**残余（提示，非缺陷）**：见 `3.1。

### 2.2 A1 —— 闭环

`/userinfo` 与 `/userdata` 已加入 protected 集合（`hardening.go:173-177`），与 `/token`、`*/authorize`、`*/callback` 共用同一个令牌桶。实测：

```
A1a /userinfo#1=401 #2=401 #3=429 /userdata#4=429     （burst=2）
A1b /healthz 5 次 → 429:0                             （仍不限流，设计如此）
A1c 桶耗尽后 /token 3 次 → 429:3                      （共享桶的副作用，见 `3.3）
```

第三轮"同一 token 连打 40 次、上游被调用 40 次"的放大路径已被限流截断。

### 2.3 A2 —— 闭环（profile 缓存侧）

**实现**（`server.go:583-589`）：`json.Marshal(profile)` 后与 `maxCachedProfile`（16 KiB）比较，超限直接 `502 temporarily_unavailable`，**不写入 `pt:`**。

实测（tokenless provider，`profile.path=data`，按 blob 长度控制）：

```
blob=  1000  status=200 storeDelta=1 handle=true
blob= 15000  status=200 storeDelta=1 handle=true
blob= 16300  status=200 storeDelta=1 handle=true      ← 16384 以下放行
blob= 17000  status=502 storeDelta=0 handle=false     ← 拒绝且不占内存
blob=100000  status=502 storeDelta=0 handle=false
```

边界正确、失败时不落缓存，符合"超出返回 502，不写内存"的设计。

## 3. 提示级观察（均非新增严重/中危）

### 3.1 N1 的部署前提没有被写全（提示）

取最后一段只在"**最后一跳确实是我们信任的代理追加的**"时成立。若 `ADAPTER_TRUST_PROXY=1` 但实例直接暴露（没有反代，或反代没设 XFF），最后一段就是攻击者自己写的：

```
N1d「203.0.113.7, 198.51.100.i」×6   → map[302:6]   ← 仍可绕过
N1e「203.0.113.7, garbage-i」×6      → map[302:6]   ← 非法值被 normalizeIP 原样当键
```

建议：`env.example:13` 的默认值从 `1` 改为注释掉的 `# ADAPTER_TRUST_PROXY=1`，并在 DEPLOY 写一句"**只有当反代替换/追加了 XFF 时才可置 1；否则限流键可被伪造**"。另外 `normalizeIP` 对无法解析的值原样返回（`hardening.go:111-122`），建议解析失败时回落 `RemoteAddr`，可顺带消掉 `N1e`。

### 3.2 A2 的会话侧残余：已知遗留，不是本轮新增（中，第三轮已报）

本轮只封了 profile 缓存。`sess:` 条目仍由 5 个参数组成、每个上限 `maxParamLen=2048`（`hardening.go:126`），而 `store.go` 的哈希与本轮快照前**逐字节相同**（`60f99900`），即 `storeMaxEntries=200_000` + 满载随机驱逐未变。实测（`5000` 条最大体积会话）：

```
R4-1 5000 sessions: heap +59 MiB, ~12511 B/entry
     外推 storeMaxEntries=200000 ≈ 2386 MiB
```

即最坏 ~2.39 GiB 常驻 + 满载后开始随机驱逐合法会话/授权码。单 IP 受 50/s 限流约束，10 分钟 TTL 下稳态约 3 万条 ≈ 375 MiB；撞到上限需要多 IP 协同。**结论：维持中危、已知、不影响本轮收敛**，建议单独立项（`sess:` 独立限额 + 满了 `503` 而不是驱逐、或 state/nonce/challenge 各降到 512）。

### 3.3 A1 修复带来的桶共享副作用（提示）

userinfo/userdata 与 authorize/token 同桶：耗尽 userinfo 后 `/token` 也 3/3 → 429（`A1c`）。正常客户端不会（burst=100），但 **NAT/企业出口 IP 后多人共享一个桶**时，一个人刷 userinfo 会连累其他人的登录。建议按端点加后缀分桶（`ip + ":userinfo"`），或给 userinfo 单独的更宽配额。

### 3.4 文档与实现不一致（提示）

实现已改为"最后一段"，但三处文档仍写"首段"：`docs/DEPLOY.md:73`、`env.example:13`、`README.md:88`。`DEPLOY:52-54` 的 nginx 段已更新正确。建议三处同步。

## 4. 收敛判断

- **N1 / A1 / A2 三个修复点：全部按预期闭环**，且第三轮的复现手法在三种部署形态下都已失效（XFF 伪造 20/20 全放行 → 本轮 6 次仅 1 次放行；userinfo 无限制 60/60 → 第 3 次即 429；>16 KiB profile 从"写入缓存"变成"502 且不写"）。
- 未发现新的可利用面。`3` 的 5 条均为提示级或已报遗留。
- **本轮无新增严重/中危，评审收敛。**

若要把收敛做成"无条件收敛"，还需两小步（均非本轮回归）：`3.1` 的 `TRUST_PROXY` 文档前提 + `3.2` 的会话表内存治理。

## 5. 复现

```bash
cd /workspace/logto && cp -r oauth2-adapter /tmp/r4 && cd /tmp/r4
cp /tmp/r4probe_test.go r4_test.go && cp /tmp/r4probe2_test.go r4b_test.go
export PATH=/tmp/go/bin:$PATH GOPATH=/tmp/gopath GOCACHE=/tmp/gocache
go vet ./... && go test ./... -count=1        # 基线
go test -run TestR4 -v -count=1 ./...        # 本轮复验（N1/A1/A2）
```

## 6. 局限

- 未在真实 nginx 拓扑下端到端验证，N1 的三形态用请求头直接模拟（append/replace/无 XFF 三种语义与 nginx 行为一致）。
- `/userdata` 与 `/userinfo` 同一处理器，A1 只对前者做了一次采样、后者做了三次，结论一致。
- 内存数字为单次采样外推（`5000` 条），量级可信；第三轮同项的 `12 511` B/条 与之吻合。
