#!/usr/bin/env bash
# scripts/run-local.sh —— 本地起一份适配器
#
# 现在只要求一个配置：允许的回调前缀。client_id / client_secret 由调用方携带，
# 适配器随二进制发布，不需要映射文件。
#
#   bash scripts/run-local.sh [args...]
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO_BIN="${GO:-}"
if [ -z "$GO_BIN" ]; then
  GO_BIN="$(command -v go 2>/dev/null || true)"
fi
if [ -z "$GO_BIN" ] && [ -x /tmp/go/bin/go ]; then
  GO_BIN=/tmp/go/bin/go
fi
if [ -z "$GO_BIN" ] || ! "$GO_BIN" version >/dev/null 2>&1; then
  echo "ERROR: Go >= 1.22 not found (set GO=/path/to/go)" >&2
  exit 1
fi

export GOCACHE="${GOCACHE:-${TMPDIR:-/tmp}/oauth2-adapter-go-cache}"
export GOPATH="${GOPATH:-${TMPDIR:-/tmp}/oauth2-adapter-gopath}"
mkdir -p "$GOCACHE"

export ADAPTER_ADDR="${ADAPTER_ADDR:-:8080}"
export ADAPTER_ISSUER="${ADAPTER_ISSUER:-http://127.0.0.1:${ADAPTER_ADDR##*:}}"
export ADAPTER_REDIRECT_PREFIXES="${ADAPTER_REDIRECT_PREFIXES:-http://127.0.0.1:3001/callback/}"
export ADAPTER_KEY_STORE="${ADAPTER_KEY_STORE:-${TMPDIR:-/tmp}/oauth2-adapter-keys.json}"

echo "[run-local] issuer=$ADAPTER_ISSUER redirects=$ADAPTER_REDIRECT_PREFIXES"
exec "$GO_BIN" run . "$@"
