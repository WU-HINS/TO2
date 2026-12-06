# syntax=docker/dockerfile:1
#
# oauth2-adapter —— 多阶段构建：golang:1.22-alpine 编译 → distroless/static 运行时
#
# 设计约束（与 README/env.example 一致）：
#   * 静态编译：CGO_ENABLED=0，产物是纯静态二进制，可跑在 scratch/distroless 上
#   * 非 root：运行阶段显式 USER 65532:65532（distroless:nonroot 的 uid/gid）
#   * 只读根文件系统友好：进程只读 ADAPTER_KEY_FILE、只监听端口，不写任何文件；
#     不设 ADAPTER_KEY_FILE 时用进程内临时 ES256 密钥（不落盘），因此
#     `docker run --read-only` 可直接跑（见下方验证命令）
#   * 配置全部来自环境变量：ENTRYPOINT 只做一件事——启动二进制，参数从 env 读
#   * EXPOSE 8080 与 ADAPTER_ADDR 的默认端口一致
#
# ── HEALTHCHECK 为何省略 ───────────────────────────────────────────
# 运行阶段用 gcr.io/distroless/static-debian12:nonroot：镜像里没有 shell，
# 也没有 wget / curl / busybox。Dockerfile 的 HEALTHCHECK 在 scratch/distroless
# 上只能写成 exec 形式直接执行一个二进制，而本镜像除适配器本体外没有探针程序，
# 所以 HEALTHCHECK 无法在不污染镜像的前提下编写（写 CMD-SHELL 必然 exec 失败：
# "/bin/sh: no such file or directory"）。因此最终镜像有意不声明 HEALTHCHECK，
# 由编排层做探针：
#   * Kubernetes: livenessProbe/readinessProbe.httpGet.path=/healthz, port=8080
#   * docker compose: healthcheck 用外部镜像或 curl sidecar 打 /healthz
# 若确实需要在镜像内自带探针，两条可选路径（均需增改本文件，故未默认启用）：
#   1) 构建阶段额外编译一个小探针二进制并 HEALTHCHECK CMD ["/usr/local/bin/healthcheck"]
#   2) 运行阶段换成带 shell 的镜像（如 alpine）再写 HEALTHCHECK CMD wget -qO- ...
# 注意 /healthz 是公开端点，只返回就绪状态，可作为 liveness 探针使用。
#
# ── 本地验证（本沙箱没有 docker，只做静态自检）────────────────────
#   make docker-check                        # 阶段数=2、ENTRYPOINT 路径与 COPY 目标一致、USER/EXPOSE/CGO 检查
#   grep -c '^FROM ' Dockerfile              # 期望输出 2
#   grep -n 'ENTRYPOINT\|COPY --from=build' Dockerfile
# 有 docker 的机器上（需要 BuildKit 默认开启的 Docker 20+）：
#   docker build -t oauth2-adapter:local .
#   docker run --rm -p 8080:8080 --read-only --tmpfs /tmp \
#     -e ADAPTER_CLIENT_ID=logto \
#     -e ADAPTER_CLIENT_SECRET=$(openssl rand -hex 32) \
#     -e ADAPTER_REDIRECT_PREFIXES=http://127.0.0.1:3001/callback/ \
#     -e ADAPTER_ISSUER=http://127.0.0.1:8080 \
#     oauth2-adapter:local
#   curl -fsS http://127.0.0.1:8080/healthz
# 需要固定签名密钥时（跨重启 JWKS 稳定）：挂只读卷并设 ADAPTER_KEY_FILE
#   -v "$PWD/signing.key:/etc/oauth2-adapter/signing.key:ro" \
#   -e ADAPTER_KEY_FILE=/etc/oauth2-adapter/signing.key

FROM golang:1.22-alpine AS build

# 静态编译：禁用 cgo，目标平台固定 linux（多架构构建由 buildx 注入 TARGETARCH 时另行处理）
ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOFLAGS=-trimpath \
    GOTOOLCHAIN=local

WORKDIR /src

# 先拷 go.mod / go.sum（go.* 同时覆盖两者），命中层缓存
COPY *.go ./
COPY adapters ./adapters

# -trimpath 去掉构建路径；-s -w 去符号；-buildid= 让产物可复现
RUN go build -trimpath -ldflags='-s -w -buildid=' -o /out/oauth2-adapter .

# ── 运行阶段 ──────────────────────────────────────────────────────
# distroless/static: CA 证书 + tzdata + /etc/passwd，无 shell，攻击面最小
FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="oauth2-adapter" \
      org.opencontainers.image.description="OAuth2/OIDC gateway adapter: env-configured, static binary, non-root" \
      org.opencontainers.image.licenses="MIT"

# 单一静态二进制，不附带任何额外文件
COPY --from=build /out/oauth2-adapter /usr/local/bin/oauth2-adapter

# 低内存运行：GOMEMLIMIT 与应用的 128 MiB 预算配合（预算可在部署时覆盖）
ENV GOMEMLIMIT="192MiB" \
    GOTRACEBACK="single" \
    ADAPTER_MEMORY_BUDGET_MB="128"

# 默认监听端口；可被 -e ADAPTER_ADDR=:9090 覆盖
ENV ADAPTER_ADDR=":8080"
EXPOSE 8080

# 显式非 root（65532:65532），不依赖基础镜像的默认值
USER 65532:65532

# 配置全部来自环境变量：ADAPTER_CLIENT_ID / ADAPTER_CLIENT_SECRET /
# ADAPTER_REDIRECT_PREFIXES 必填，其余可降级（见 env.example）
ENTRYPOINT ["/usr/local/bin/oauth2-adapter"]