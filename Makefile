# oauth2-adapter —— 本地构建 / 测试 / 容器任务入口
#
# 默认 target 打印帮助（make / make help）。
# 所有命令都不隐式联网：go.mod 无外部依赖，构建与测试只用本地工具链。
#
# 沙箱约定（Go 装在 /tmp/go/bin，缓存重定向到 /tmp）：
#   export PATH=/tmp/go/bin:$PATH GOPATH=/tmp/gopath GOCACHE=/tmp/gocache
# PATH 里没有 go 时，下面的 GO 变量会自动回退到 /tmp/go/bin/go。

SHELL := /bin/bash
.DEFAULT_GOAL := help

# 可覆盖变量：make build BIN=bin/adapter / GO=/usr/local/go/bin/go / IMAGE=registry/x:tag
GO      ?= $(shell command -v go 2>/dev/null || echo /tmp/go/bin/go)
BIN     ?= oauth2adapter
IMAGE   ?= oauth2-adapter:local
GOFLAGS ?=

.PHONY: help all build test vet fmt run local docker docker-check clean

## help: 显示可用目标（默认 target）
help:
	@printf '%s\n' \
	  'oauth2-adapter 任务入口（默认 target = help）' \
	  '' \
	  '  make build        编译静态二进制（CGO_ENABLED=0，输出 $(BIN)）' \
	  '  make test         go test ./...（-count=1，禁用测试缓存）' \
	  '  make vet          go vet ./...' \
	  '  make fmt          gofmt 格式化全部 Go 源文件' \
	  '  make run          前台运行适配器（直接 go run .，读当前环境变量）' \
	  '  make local        用 env.example 的最小变量集启动（scripts/run-local.sh）' \
	  '  make docker       构建容器镜像（需要 docker；本沙箱无 docker）' \
	  '  make docker-check Dockerfile 静态自检（无 docker 环境下的替代验收）' \
	  '  make clean        清理二进制与测试缓存' \
	  '' \
	  '变量：GO=$(GO)  BIN=$(BIN)  IMAGE=$(IMAGE)' \
	  '沙箱：export PATH=/tmp/go/bin:$$PATH GOPATH=/tmp/gopath GOCACHE=/tmp/gocache'

## all: build + vet + test
all: build vet test

## build: 编译静态二进制
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w -buildid=' -o $(BIN) .
	@printf 'built %s (%s)\n' "$(BIN)" "$$(ls -lh $(BIN) | awk '{print $$5}')"

## test: 单元测试
test:
	$(GO) test ./... -count=1

## vet: 静态检查
vet:
	$(GO) vet ./...

## fmt: 格式化
fmt:
	$(GO) fmt ./...
	@unformatted="$$(gofmt -l . 2>/dev/null || true)"; \
	 if [ -n "$$unformatted" ]; then echo "still unformatted:\n$$unformatted"; exit 1; fi

## run: 直接 go run（读当前 shell 的环境变量）
run:
	$(GO) run .

## local: 最小环境变量集启动
local:
	bash scripts/run-local.sh

## docker: 构建镜像
docker:
	@command -v docker >/dev/null 2>&1 || { \
	  echo "docker 不可用（本沙箱无 docker）。"; \
	  echo "替代验收：make docker-check（Dockerfile 静态自检）"; \
	  echo "有 docker 的机器上：docker build -t $(IMAGE) ."; \
	  exit 1; }
	docker build -t $(IMAGE) .

## docker-check: Dockerfile 静态自检（无 docker 环境）
docker-check:
	@set -euo pipefail; \
	f=Dockerfile; \
	test -f $$f || { echo "FAIL: 缺少 $$f"; exit 1; }; \
	stages=$$(grep -c '^FROM ' $$f); \
	[ "$$stages" -eq 2 ] || { echo "FAIL: 期望 2 个构建阶段（golang 构建 + 运行时），实际 $$stages"; exit 1; }; \
	entry=$$(sed -n 's/^ENTRYPOINT \["\([^"]*\)"\]$$/\1/p' $$f); \
	dst=$$(sed -n 's/^COPY --from=build [^ ]* \([^ ]*\)$$/\1/p' $$f); \
	[ -n "$$entry" ] || { echo "FAIL: 未找到 ENTRYPOINT [\"...\"]"; exit 1; }; \
	[ "$$dst" = "$$entry" ] || { echo "FAIL: ENTRYPOINT 路径 $$entry 与 COPY --from=build 目标 $$dst 不一致"; exit 1; }; \
	grep -qx 'USER 65532:65532' $$f || { echo "FAIL: 运行阶段必须显式非 root（USER 65532:65532）"; exit 1; }; \
	grep -qx 'EXPOSE 8080' $$f || { echo "FAIL: 缺少 EXPOSE 8080"; exit 1; }; \
	grep -q 'CGO_ENABLED=0' $$f || { echo "FAIL: 缺少 CGO_ENABLED=0（静态编译）"; exit 1; }; \
	echo "OK: 2 阶段 / ENTRYPOINT=$$entry / COPY 目标一致 / USER 65532:65532 / EXPOSE 8080 / CGO_ENABLED=0"

## clean: 清理产物
clean:
	rm -f $(BIN) coverage.out
	$(GO) clean -testcache
	@echo "cleaned $(BIN), test cache"
