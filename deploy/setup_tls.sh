#!/usr/bin/env bash
set -euo pipefail

# Foolproof interactive & CLI TLS setup wizard for Ops MCP Hub (Cloudflare CDN friendly).
ENV_FILE="${ENV_FILE:-/etc/ops-mcp-hub.env}"
TLS_DIR="${TLS_DIR:-/etc/ops-mcp-hub/tls}"
SERVICE_NAME="${SERVICE_NAME:-ops-mcp-hub}"

MODE=""
DOMAIN=""
PORT=""
CERT_SRC=""
KEY_SRC=""
NO_RESTART="0"

usage() {
  cat <<'EOF'
Usage:
  bash deploy/setup_tls.sh                                       # Interactive wizard
  bash deploy/setup_tls.sh --self-signed --domain <host> [--port 2096]
  bash deploy/setup_tls.sh --cert <cert.pem> --key <key.pem> --domain <host> [--port 2096]
  bash deploy/setup_tls.sh --disable [--port 8787]

Options:
  --self-signed          Enable auto-generated 10-year self-signed TLS (Cloudflare Full mode)
  --cert <path>          Use existing PEM certificate file (Cloudflare Origin Cert / Let's Encrypt)
  --key <path>           Use existing PEM private key file (optional if bundled in --cert)
  --domain <host|url>    Public domain or URL (e.g. mcp.592222.xyz or https://mcp.592222.xyz:2096)
  --port <port>          Listen port (Cloudflare HTTPS ports: 443, 2053, 2083, 2087, 2096, 8443)
  --disable              Disable native TLS and switch back to plain HTTP
  --env-file <path>      Target env file (default: /etc/ops-mcp-hub.env)
  --tls-dir <path>       Directory to store certificates (default: /etc/ops-mcp-hub/tls)
  --no-restart           Update config without restarting systemd service
  -h, --help             Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --self-signed) MODE="self-signed"; shift 1 ;;
    --cert) MODE="files"; CERT_SRC="${2:-}"; shift 2 ;;
    --key) KEY_SRC="${2:-}"; shift 2 ;;
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --disable) MODE="disable"; shift 1 ;;
    --env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --tls-dir) TLS_DIR="${2:-}"; shift 2 ;;
    --no-restart) NO_RESTART="1"; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "[tls-setup] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "[tls-setup] Error: python3 is required." >&2
  exit 1
fi

get_env_val() {
  local key="$1"
  if [ -f "$ENV_FILE" ]; then
    python3 - "$ENV_FILE" "$key" <<'PY'
import sys
path, key = sys.argv[1], sys.argv[2]
val = ""
with open(path, "r", encoding="utf-8", errors="replace") as f:
    for raw in f:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() == key:
            val = v.strip()
print(val)
PY
  fi
}

upsert_env_vars() {
  local env_dir
  env_dir="$(dirname "$ENV_FILE")"
  mkdir -p "$env_dir"
  python3 - "$ENV_FILE" "$@" <<'PY'
import os, secrets, sys

env_path = sys.argv[1]
updates = {}
for item in sys.argv[2:]:
    k, v = item.split("=", 1)
    updates[k] = v

lines = []
if os.path.isfile(env_path):
    with open(env_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
else:
    lines = [
        "MCP_HUB_HOST=0.0.0.0",
        "MCP_HUB_PORT=2096",
        f"MCP_HUB_TOKEN={secrets.token_hex(16)}",
        "MCP_HUB_READONLY=1",
        "MCP_HUB_GITHUB_REPO=Jeanbin/mcp_hub",
    ]

seen = set()
new_lines = []
for raw in lines:
    stripped = raw.strip()
    if stripped and not stripped.startswith("#") and "=" in stripped:
        k = stripped.split("=", 1)[0].strip()
        if k in updates:
            new_lines.append(f"{k}={updates[k]}")
            seen.add(k)
            continue
    new_lines.append(raw)

for k, v in updates.items():
    if k not in seen:
        new_lines.append(f"{k}={v}")

with open(env_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(new_lines) + "\n")
PY
  chmod 600 "$ENV_FILE" 2>/dev/null || true
}

normalize_public_url() {
  local raw_domain="$1"
  local port="$2"
  local scheme="$3"
  python3 - "$raw_domain" "$port" "$scheme" <<'PY'
import sys
from urllib.parse import urlparse

raw, port, scheme = sys.argv[1].strip(), sys.argv[2].strip(), sys.argv[3].strip()
if not raw:
    print("")
    raise SystemExit(0)
if "://" not in raw:
    raw = f"{scheme}://{raw}"
u = urlparse(raw)
host = u.hostname or ""
if not host:
    print("")
    raise SystemExit(0)
use_port = str(u.port) if u.port else port
if (scheme == "https" and use_port == "443") or (scheme == "http" and use_port == "80"):
    print(f"{scheme}://{host}")
else:
    print(f"{scheme}://{host}:{use_port}")
PY
}

validate_cert_pair() {
  local cert="$1"
  local key="${2:-}"
  python3 - "$cert" "$key" <<'PY'
import ssl, sys
cert, key = sys.argv[1], sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(certfile=cert, keyfile=key or None)
print("OK")
PY
}

read_pem_from_stdin() {
  local out_file="$1"
  local saw_end="0"
  : > "$out_file"
  while IFS= read -r line; do
    line="${line%$'\r'}"
    if [ -z "$line" ] && [ "$saw_end" = "1" ]; then
      break
    fi
    if [ -n "$line" ]; then
      printf '%s\n' "$line" >> "$out_file"
      case "$line" in
        *"-----END "*) saw_end="1" ;;
      esac
    fi
  done
}

restart_and_check() {
  local scheme="$1"
  local check_port="$2"
  if [ "$NO_RESTART" = "1" ]; then
    echo "[tls-setup] --no-restart set; skipped service restart."
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ] && systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
    echo "[tls-setup] Restarting systemd service ${SERVICE_NAME}..."
    systemctl restart "$SERVICE_NAME"
    sleep 1
    if command -v curl >/dev/null 2>&1; then
      echo "[tls-setup] Health check:"
      if [ "$scheme" = "https" ]; then
        curl -ksS "https://127.0.0.1:${check_port}/health" || true
      else
        curl -sS "http://127.0.0.1:${check_port}/health" || true
      fi
      echo ""
    fi
  else
    echo "[tls-setup] Config saved to $ENV_FILE. Restart Hub to apply changes."
  fi
}

CUR_PORT="$(get_env_val MCP_HUB_PORT)"
CUR_PUBLIC_URL="$(get_env_val MCP_HUB_PUBLIC_URL)"

if [ -z "$MODE" ]; then
  echo "========================================================"
  echo "  Ops MCP Hub 原生 TLS 傻瓜式配置向导 (适配 Cloudflare CDN)"
  echo "========================================================"
  echo "当前配置文件: $ENV_FILE"
  echo "当前端口:     ${CUR_PORT:-8787}"
  echo "当前公网地址: ${CUR_PUBLIC_URL:-未设置}"
  echo ""
  echo "请选择 TLS 模式："
  echo "  1) [最省事] 一键自动生成 10 年自签证书 (搭配 Cloudflare SSL/TLS = Full，零手动申请)"
  echo "  2) [最推荐] 粘贴 Cloudflare 源服务器证书 (搭配 Cloudflare SSL/TLS = Full strict，15 年有效)"
  echo "  3) 使用服务器已有证书文件路径 (例如 Let's Encrypt / acme.sh)"
  echo "  4) 关闭原生 TLS，恢复明文 HTTP"
  echo ""
  read -r -p "请输入选项 [1-4] (默认 1): " CHOICE
  CHOICE="${CHOICE:-1}"
  case "$CHOICE" in
    1) MODE="self-signed" ;;
    2) MODE="paste" ;;
    3) MODE="files" ;;
    4) MODE="disable" ;;
    *)
      echo "[tls-setup] 无效选项: $CHOICE" >&2
      exit 1
      ;;
  esac
fi

if [ "$MODE" = "disable" ]; then
  if [ -z "$PORT" ]; then
    DEFAULT_HTTP_PORT="${CUR_PORT:-8787}"
    if [ -t 0 ]; then
      read -r -p "恢复 HTTP 监听端口 (默认 ${DEFAULT_HTTP_PORT}): " PORT
    fi
    PORT="${PORT:-$DEFAULT_HTTP_PORT}"
  fi
  upsert_env_vars \
    "MCP_HUB_PORT=$PORT" \
    "MCP_HUB_TLS_CERT=" \
    "MCP_HUB_TLS_KEY=" \
    "MCP_HUB_TLS_CLIENT_CA=" \
    "MCP_HUB_TLS_SELF_SIGNED=0"
  echo "[tls-setup] 已关闭原生 TLS（端口 ${PORT}）。"
  restart_and_check "http" "$PORT"
  exit 0
fi

DEFAULT_PORT="2096"
if [ -n "$CUR_PORT" ] && [ "$CUR_PORT" != "8787" ]; then
  DEFAULT_PORT="$CUR_PORT"
fi
if [ -z "$PORT" ]; then
  if [ -t 0 ]; then
    echo ""
    echo "提示：Cloudflare CDN 支持的 HTTPS 端口为 443, 2053, 2083, 2087, 2096, 8443"
    read -r -p "请输入 HTTPS 监听端口 (默认 ${DEFAULT_PORT}): " PORT
  fi
  PORT="${PORT:-$DEFAULT_PORT}"
fi

if [ -z "$DOMAIN" ] && [ -t 0 ]; then
  read -r -p "请输入访问域名或完整 URL (例如 mcp.592222.xyz，留空保留原值 ${CUR_PUBLIC_URL:-无}): " DOMAIN
fi

PUBLIC_URL="$CUR_PUBLIC_URL"
if [ -n "$DOMAIN" ]; then
  PUBLIC_URL="$(normalize_public_url "$DOMAIN" "$PORT" "https")"
elif [ -n "$PUBLIC_URL" ]; then
  PUBLIC_URL="$(normalize_public_url "$PUBLIC_URL" "$PORT" "https")"
fi

if [ "$MODE" = "self-signed" ]; then
  if ! command -v openssl >/dev/null 2>&1; then
    echo "[tls-setup] Error: openssl 未安装，请先执行 apt install -y openssl 或 yum install -y openssl。" >&2
    exit 1
  fi
  mkdir -p "$TLS_DIR"
  chmod 700 "$TLS_DIR" 2>/dev/null || true
  upsert_env_vars \
    "MCP_HUB_PORT=$PORT" \
    "MCP_HUB_PUBLIC_URL=$PUBLIC_URL" \
    "MCP_HUB_TLS_CERT=" \
    "MCP_HUB_TLS_KEY=" \
    "MCP_HUB_TLS_SELF_SIGNED=1" \
    "MCP_HUB_TLS_DIR=$TLS_DIR"
  echo ""
  echo "[tls-setup] 已开启自动自签证书模式（重启 Hub 后自动在 ${TLS_DIR} 生成并复用 10 年期证书）。"
  restart_and_check "https" "$PORT"
  echo ""
  echo "=== 下一步检查清单 ==="
  echo "1. 云服务器安全组/防火墙放行 TCP 端口: ${PORT}"
  echo "2. Cloudflare 控制台 -> SSL/TLS -> 概述 -> 选择「完全 (Full)」模式"
  if [ -n "$PUBLIC_URL" ]; then
    echo "3. 浏览器打开访问: ${PUBLIC_URL}/"
  fi
  exit 0
fi

if [ "$MODE" = "paste" ]; then
  mkdir -p "$TLS_DIR"
  chmod 700 "$TLS_DIR" 2>/dev/null || true
  TMP_CERT="$(mktemp)"
  TMP_KEY="$(mktemp)"
  trap 'rm -f "$TMP_CERT" "$TMP_KEY"' EXIT

  echo ""
  echo "请在 Cloudflare 控制台 -> SSL/TLS -> 源服务器 -> 创建证书，然后粘贴内容："
  echo "--- 第 1 步：粘贴 Origin Certificate (-----BEGIN CERTIFICATE----- 开头)，粘贴完后多按一次回车结束 ---"
  read_pem_from_stdin "$TMP_CERT"
  echo ""
  echo "--- 第 2 步：粘贴 Private Key (-----BEGIN PRIVATE KEY----- 开头)，粘贴完后多按一次回车结束 ---"
  read_pem_from_stdin "$TMP_KEY"

  echo "[tls-setup] 正在校验证书与私钥是否匹配..."
  if ! validate_cert_pair "$TMP_CERT" "$TMP_KEY" >/dev/null; then
    echo "[tls-setup] Error: 证书或私钥格式有误，或两者不匹配。未修改现有配置。" >&2
    exit 1
  fi

  DEST_CERT="${TLS_DIR}/origin.pem"
  DEST_KEY="${TLS_DIR}/origin.key"
  cp "$TMP_CERT" "$DEST_CERT"
  cp "$TMP_KEY" "$DEST_KEY"
  chmod 644 "$DEST_CERT" 2>/dev/null || true
  chmod 600 "$DEST_KEY" 2>/dev/null || true

  upsert_env_vars \
    "MCP_HUB_PORT=$PORT" \
    "MCP_HUB_PUBLIC_URL=$PUBLIC_URL" \
    "MCP_HUB_TLS_CERT=$DEST_CERT" \
    "MCP_HUB_TLS_KEY=$DEST_KEY" \
    "MCP_HUB_TLS_SELF_SIGNED=0"

  echo "[tls-setup] 证书校验通过并已保存到 ${DEST_CERT} / ${DEST_KEY}。"
  restart_and_check "https" "$PORT"
  echo ""
  echo "=== 下一步检查清单 ==="
  echo "1. 云服务器安全组/防火墙放行 TCP 端口: ${PORT}"
  echo "2. Cloudflare 控制台 -> SSL/TLS -> 概述 -> 选择「完全（严格） / Full (strict)」模式"
  if [ -n "$PUBLIC_URL" ]; then
    echo "3. 浏览器打开访问: ${PUBLIC_URL}/"
  fi
  exit 0
fi

if [ "$MODE" = "files" ]; then
  if [ -z "$CERT_SRC" ] && [ -t 0 ]; then
    read -r -p "请输入证书 PEM 文件路径 (例如 /etc/ops-mcp-hub/origin.pem): " CERT_SRC
  fi
  if [ -z "$KEY_SRC" ] && [ -t 0 ]; then
    read -r -p "请输入私钥 KEY 文件路径 (若已合并在证书文件内可直接回车跳过): " KEY_SRC
  fi
  if [ -z "$CERT_SRC" ] || [ ! -f "$CERT_SRC" ]; then
    echo "[tls-setup] Error: 证书文件不存在: ${CERT_SRC:-<empty>}" >&2
    exit 1
  fi
  if [ -n "$KEY_SRC" ] && [ ! -f "$KEY_SRC" ]; then
    echo "[tls-setup] Error: 私钥文件不存在: $KEY_SRC" >&2
    exit 1
  fi

  echo "[tls-setup] 正在校验证书与私钥..."
  if ! validate_cert_pair "$CERT_SRC" "$KEY_SRC" >/dev/null; then
    echo "[tls-setup] Error: 证书加载失败，请检查文件格式及匹配关系。" >&2
    exit 1
  fi

  upsert_env_vars \
    "MCP_HUB_PORT=$PORT" \
    "MCP_HUB_PUBLIC_URL=$PUBLIC_URL" \
    "MCP_HUB_TLS_CERT=$CERT_SRC" \
    "MCP_HUB_TLS_KEY=$KEY_SRC" \
    "MCP_HUB_TLS_SELF_SIGNED=0"

  echo "[tls-setup] 证书校验通过，配置已写入 ${ENV_FILE}。"
  restart_and_check "https" "$PORT"
  echo ""
  echo "=== 下一步检查清单 ==="
  echo "1. 云服务器安全组/防火墙放行 TCP 端口: ${PORT}"
  echo "2. Cloudflare 控制台 -> SSL/TLS -> 概述 -> 选择「完全（严格） / Full (strict)」"
  if [ -n "$PUBLIC_URL" ]; then
    echo "3. 浏览器打开访问: ${PUBLIC_URL}/"
  fi
  exit 0
fi
