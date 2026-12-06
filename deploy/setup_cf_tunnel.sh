#!/usr/bin/env bash
set -euo pipefail

# Foolproof interactive & CLI Cloudflare Tunnel setup wizard for Ops MCP Hub
# (ideal for servers/containers without a public IP or open inbound firewall ports).
INSTALL_DIR="${INSTALL_DIR:-/opt/ops-mcp-hub}"
ENV_FILE="${ENV_FILE:-/etc/ops-mcp-hub.env}"
SERVICE_NAME="${SERVICE_NAME:-ops-mcp-hub}"
CF_CONFIG_DIR="${CF_CONFIG_DIR:-}"

MODE=""
TOKEN="${CF_TUNNEL_TOKEN:-}"
DOMAIN=""
PROTOCOL=""
EDGE_IP=""
HOST=""
PORT=""
BIN_PATH=""
DOWNLOAD_URL=""
SKIP_INSTALL="0"
NO_RESTART="0"
AUTO_DEFAULTS="0"

usage() {
  cat <<'EOF'
Usage:
  bash deploy/setup_cf_tunnel.sh                                           # Interactive wizard
  bash deploy/setup_cf_tunnel.sh --token <TOKEN> [--domain <host>] [--protocol http2]
  bash deploy/setup_cf_tunnel.sh --auto-login <domain> [--protocol http2]  # Browser OAuth + auto tunnel & DNS
  bash deploy/setup_cf_tunnel.sh --quick [--protocol http2]
  bash deploy/setup_cf_tunnel.sh --disable
  bash deploy/setup_cf_tunnel.sh --install-only [--bin <path>]

Options:
  --token <token>         Enable Named Tunnel with Cloudflare Zero Trust Tunnel Token
                          (also accepts full 'cloudflared service install <token>' string)
  --auto-login [domain]   Browser OAuth login -> auto create tunnel, DNS CNAME & config.yml
  --quick                 Enable zero-account free Quick Tunnel (https://*.trycloudflare.com)
  --disable               Disable Cloudflare Tunnel
  --domain <host|url>     Public domain or URL (optional for --token; required for --auto-login)
  --protocol <proto>      Transport protocol: auto, http2 (recommended in CN/NAT), quic
  --edge-ip <ver>         Edge IP version: auto, 4, 6
  --host <addr>           Hub listen host (default: 127.0.0.1 when enabling tunnel)
  --port <port>           Hub local listen port (default: keep current or 8787)
  --bin <path>            Explicit cloudflared binary path (or install target path)
  --download-url <url>    Custom download URL/mirror for cloudflared binary
  --install-only          Only install cloudflared binary without editing Hub config
  --skip-install          Skip automatic cloudflared binary installation
  --defaults              Use recommended defaults (127.0.0.1, port 8787, http2) without extra prompts
  --env-file <path>       Target env file (default: /etc/ops-mcp-hub.env)
  --install-dir <path>    Hub install directory (default: /opt/ops-mcp-hub)
  --config-dir <path>     Directory to store OAuth cert/config.yml (default: /etc/ops-mcp-hub/cloudflared)
  --service-name <name>   Systemd service name (default: ops-mcp-hub)
  --no-restart            Update config without restarting systemd service
  -h, --help              Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --token) MODE="token"; TOKEN="${2:-}"; shift 2 ;;
    --auto-login)
      MODE="auto-login"
      if [ $# -ge 2 ] && [ -n "${2:-}" ] && [ "${2#-}" = "$2" ]; then
        DOMAIN="$2"
        shift 2
      else
        shift 1
      fi
      ;;
    --quick) MODE="quick"; shift 1 ;;
    --disable) MODE="disable"; shift 1 ;;
    --install-only) MODE="install-only"; shift 1 ;;
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --protocol) PROTOCOL="${2:-}"; shift 2 ;;
    --edge-ip) EDGE_IP="${2:-}"; shift 2 ;;
    --host) HOST="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --bin) BIN_PATH="${2:-}"; shift 2 ;;
    --download-url) DOWNLOAD_URL="${2:-}"; shift 2 ;;
    --skip-install) SKIP_INSTALL="1"; shift 1 ;;
    --defaults) AUTO_DEFAULTS="1"; shift 1 ;;
    --env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --config-dir) CF_CONFIG_DIR="${2:-}"; shift 2 ;;
    --service-name) SERVICE_NAME="${2:-}"; shift 2 ;;
    --no-restart) NO_RESTART="1"; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "[cf-tunnel] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "[cf-tunnel] Error: python3 is required." >&2
  exit 1
fi

has_tty() {
  if [ "${OPS_HUB_USE_STDIN:-0}" = "1" ]; then
    return 0
  fi
  [ -t 0 ] || ( : </dev/tty ) 2>/dev/null
}

prompt_read() {
  local prompt="$1"
  local varname="$2"
  local val=""
  if [ "${OPS_HUB_USE_STDIN:-0}" = "1" ] || [ -t 0 ]; then
    IFS= read -r -p "$prompt" val || true
  elif ( : </dev/tty ) 2>/dev/null; then
    IFS= read -r -p "$prompt" val </dev/tty || true
  fi
  val="${val%$'\r'}"
  printf -v "$varname" '%s' "$val"
}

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
        "MCP_HUB_HOST=127.0.0.1",
        "MCP_HUB_PORT=8787",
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
  python3 - "$raw_domain" <<'PY'
import sys
from urllib.parse import urlparse

raw = sys.argv[1].strip()
if not raw:
    print("")
    raise SystemExit(0)
if "://" not in raw:
    raw = f"https://{raw}"
u = urlparse(raw)
host = u.hostname or ""
if not host:
    print("")
    raise SystemExit(0)
scheme = u.scheme if u.scheme in ("http", "https") else "https"
if u.port and not ((scheme == "https" and u.port == 443) or (scheme == "http" and u.port == 80)):
    print(f"{scheme}://{host}:{u.port}")
else:
    print(f"{scheme}://{host}")
PY
}

normalize_bare_hostname() {
  local raw_domain="$1"
  python3 - "$raw_domain" <<'PY'
import sys
from urllib.parse import urlparse

raw = sys.argv[1].strip()
if not raw:
    print("")
    raise SystemExit(0)
if "://" not in raw:
    raw = f"https://{raw}"
u = urlparse(raw)
print((u.hostname or "").strip().rstrip("."))
PY
}

extract_clean_token() {
  local raw_tok="$1"
  python3 - "$raw_tok" <<'PY'
import re, sys
raw = " ".join(sys.argv[1].strip().split())
if not raw:
    print("")
    raise SystemExit(0)
# Allow pasting full dashboard commands such as:
#   sudo cloudflared service install eyJhIjoi...
#   cloudflared tunnel run --token eyJhIjoi...
m = re.search(r"(?:--token|install)\s+([A-Za-z0-9_+=/.-]{20,})", raw)
if m:
    print(m.group(1).strip("'\""))
else:
    print(raw.strip("'\""))
PY
}

inspect_token_id() {
  local tok="$1"
  python3 - "$tok" <<'PY'
import base64, json, sys
tok = sys.argv[1].strip()
try:
    padded = tok + "=" * ((4 - len(tok) % 4) % 4)
    obj = json.loads(base64.b64decode(padded.encode("ascii")).decode("utf-8"))
    if isinstance(obj, dict) and obj.get("t"):
        print(str(obj["t"]))
except Exception:
    pass
PY
}

extract_uuid() {
  local raw_text="$1"
  python3 - "$raw_text" <<'PY'
import re, sys
m = re.search(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", sys.argv[1])
print(m.group(0).lower() if m else "")
PY
}

detect_cloudflared() {
  if [ -n "$BIN_PATH" ] && [ -x "$BIN_PATH" ]; then
    echo "$BIN_PATH"
    return 0
  fi
  if command -v cloudflared >/dev/null 2>&1; then
    command -v cloudflared
    return 0
  fi
  for cand in "$INSTALL_DIR/.bin/cloudflared" /usr/local/bin/cloudflared /usr/bin/cloudflared /opt/homebrew/bin/cloudflared; do
    if [ -x "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

download_file() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "[cf-tunnel] Error: curl or wget is required to download cloudflared." >&2
    return 1
  fi
}

install_cloudflared() {
  local os_name arch_raw asset url target_bin tmp_bin
  os_name="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch_raw="$(uname -m)"

  if [ -n "$DOWNLOAD_URL" ]; then
    url="$DOWNLOAD_URL"
  elif [ "$os_name" = "linux" ]; then
    case "$arch_raw" in
      x86_64|amd64) asset="cloudflared-linux-amd64" ;;
      aarch64|arm64) asset="cloudflared-linux-arm64" ;;
      armv7*|armhf) asset="cloudflared-linux-armhf" ;;
      armv6*|arm) asset="cloudflared-linux-arm" ;;
      i386|i686|386) asset="cloudflared-linux-386" ;;
      *)
        echo "[cf-tunnel] Error: unsupported Linux architecture '$arch_raw'. Please install cloudflared manually or pass --download-url." >&2
        return 1
        ;;
    esac
    url="https://github.com/cloudflare/cloudflared/releases/latest/download/${asset}"
  else
    echo "[cf-tunnel] Auto-download currently supports Linux (detected: ${os_name}/${arch_raw})." >&2
    echo "[cf-tunnel] Please install cloudflared manually (e.g. 'brew install cloudflared' on macOS) or pass --bin / --download-url." >&2
    return 1
  fi

  if [ -n "$BIN_PATH" ]; then
    target_bin="$BIN_PATH"
  elif [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
    target_bin="/usr/local/bin/cloudflared"
  else
    target_bin="${INSTALL_DIR}/.bin/cloudflared"
  fi

  mkdir -p "$(dirname "$target_bin")"
  tmp_bin="$(mktemp)"

  echo "[cf-tunnel] 正在下载 cloudflared: $url" >&2
  if ! download_file "$url" "$tmp_bin"; then
    rm -f "$tmp_bin"
    echo "[cf-tunnel] Error: failed to download cloudflared. If GitHub is unreachable, retry with --download-url <mirror_url>." >&2
    return 1
  fi

  chmod 755 "$tmp_bin"
  if ! "$tmp_bin" --version >/dev/null 2>&1; then
    rm -f "$tmp_bin"
    echo "[cf-tunnel] Error: downloaded cloudflared binary failed verification (--version)." >&2
    return 1
  fi

  mv "$tmp_bin" "$target_bin"
  chmod 755 "$target_bin"
  local ver
  ver="$("$target_bin" --version 2>&1 | head -n 1 || true)"
  echo "[cf-tunnel] cloudflared 已安装: ${target_bin} (${ver})" >&2
  echo "$target_bin"
}

ensure_cloudflared() {
  local found=""
  if found="$(detect_cloudflared 2>/dev/null || true)" && [ -n "$found" ]; then
    echo "$found"
    return 0
  fi
  if [ "$SKIP_INSTALL" = "1" ]; then
    echo "[cf-tunnel] Error: cloudflared not found and --skip-install was specified." >&2
    return 1
  fi
  install_cloudflared
}

print_ready_summary() {
  local url="$1"
  local admin_token="$2"
  local status_line="$3"
  echo ""
  echo "================================================================"
  echo "  Ops MCP Hub + Cloudflare Tunnel 已就绪！"
  echo "================================================================"
  if [ -n "$status_line" ]; then
    echo "隧道状态:      ${status_line}"
  fi
  if [ -n "$url" ]; then
    echo "Web 控制台:    ${url}/"
    echo "MCP 端点:      ${url}/mcp"
  fi
  if [ -n "$admin_token" ]; then
    echo "管理员 Token:  ${admin_token}"
  fi
  echo "配置文件:      ${ENV_FILE}"
  echo "================================================================"
}

restart_and_verify() {
  local expect_mode="$1"
  local check_port="$2"
  if [ "$NO_RESTART" = "1" ]; then
    echo "[cf-tunnel] --no-restart set; skipped service restart."
    return 0
  fi

  local tls_cert tls_self scheme curl_opts admin_token
  tls_cert="$(get_env_val MCP_HUB_TLS_CERT)"
  tls_self="$(get_env_val MCP_HUB_TLS_SELF_SIGNED)"
  admin_token="$(get_env_val MCP_HUB_TOKEN)"
  if [ -n "$tls_cert" ] || [ "$tls_self" = "1" ] || [ "$tls_self" = "true" ]; then
    scheme="https"
    curl_opts="-ksS"
  else
    scheme="http"
    curl_opts="-sS"
  fi

  if command -v systemctl >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ] && systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
    echo "[cf-tunnel] 正在重启系统服务 ${SERVICE_NAME}..."
    systemctl restart "$SERVICE_NAME"
    sleep 2
  elif [ -f "${INSTALL_DIR}/hub.py" ]; then
    echo "[cf-tunnel] 未检测到 systemd（或非 root），正在后台启动 Ops MCP Hub..."
    if command -v pkill >/dev/null 2>&1; then
      pkill -f "${INSTALL_DIR}/hub.py" >/dev/null 2>&1 || true
      sleep 1
    fi
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
    local log_out="/var/log/ops-mcp-hub.log"
    if [ ! -w /var/log ]; then
      log_out="${INSTALL_DIR}/ops-mcp-hub.log"
    fi
    nohup python3 "${INSTALL_DIR}/hub.py" >"$log_out" 2>&1 &
    sleep 2
  else
    echo "[cf-tunnel] Config saved to ${ENV_FILE}. Restart Ops MCP Hub to apply changes."
    return 0
  fi

  if ! command -v curl >/dev/null 2>&1; then
    return 0
  fi

  if [ "$expect_mode" = "off" ] || [ -z "$admin_token" ]; then
    echo "[cf-tunnel] 本地健康检查:"
    curl $curl_opts "${scheme}://127.0.0.1:${check_port}/health" || true
    echo ""
    return 0
  fi

  echo "[cf-tunnel] 等待 Cloudflare 隧道建连并获取公网地址（最多 18 秒）..."
  local i resp parsed last_url="" last_st="" last_proto="" last_locs=""
  for i in $(seq 1 18); do
    resp="$(curl $curl_opts -H "Authorization: Bearer ${admin_token}" "${scheme}://127.0.0.1:${check_port}/api/admin/tunnel" 2>/dev/null || true)"
    if [ -n "$resp" ]; then
      parsed="$(python3 - "$resp" "$expect_mode" <<'PY'
import json, sys
raw, mode = sys.argv[1], sys.argv[2]
try:
    data = json.loads(raw)
    t = data.get("tunnel") or {}
except Exception:
    raise SystemExit(0)
st = t.get("status", "")
url = t.get("public_url") or ""
proto = t.get("active_protocol") or t.get("protocol") or ""
locs = ",".join(t.get("edge_locations") or [])
err = t.get("last_error") or ""
if mode == "quick":
    ready = (st == "running") and (".trycloudflare.com" in url)
else:
    # For token/config mode, wait briefly for auto-discovered hostname if still empty on early ticks
    ready = (st == "running") and bool(url)
tag = "READY" if ready else ("RUNNING_NOURL" if st == "running" else ("ERR" if err else "WAIT"))
print(f"{tag}|{st}|{url}|{proto}|{locs}|{err}")
PY
)"
      IFS='|' read -r tag last_st last_url last_proto last_locs _err <<< "$parsed"
      if [ "$tag" = "READY" ]; then
        print_ready_summary "$last_url" "$admin_token" "${last_st} (mode=${expect_mode}, protocol=${last_proto}, edge=${last_locs:-auto})"
        return 0
      fi
      if [ "$tag" = "RUNNING_NOURL" ] && [ "$i" -ge 8 ]; then
        print_ready_summary "$last_url" "$admin_token" "${last_st} (mode=${expect_mode}, protocol=${last_proto}, edge=${last_locs:-auto})"
        return 0
      fi
    fi
    sleep 1
  done

  if [ "$last_st" = "running" ]; then
    print_ready_summary "$last_url" "$admin_token" "${last_st} (mode=${expect_mode}, protocol=${last_proto}, edge=${last_locs:-auto})"
    return 0
  fi

  echo "[cf-tunnel] 隧道仍在后台建连中，可稍后查看日志确认："
  if command -v journalctl >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    echo "  journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
  else
    echo "  tail -n 50 ${INSTALL_DIR}/ops-mcp-hub.log"
  fi
}

CUR_HOST="$(get_env_val MCP_HUB_HOST)"
CUR_PORT="$(get_env_val MCP_HUB_PORT)"
CUR_PUBLIC_URL="$(get_env_val MCP_HUB_PUBLIC_URL)"
CUR_TUNNEL="$(get_env_val MCP_HUB_CF_TUNNEL)"
CUR_PROTOCOL="$(get_env_val MCP_HUB_CF_TUNNEL_PROTOCOL)"
CUR_EDGE_IP="$(get_env_val MCP_HUB_CF_TUNNEL_EDGE_IP_VERSION)"
CUR_TLS_CERT="$(get_env_val MCP_HUB_TLS_CERT)"
CUR_TLS_SELF="$(get_env_val MCP_HUB_TLS_SELF_SIGNED)"
DETECTED_BIN="$(detect_cloudflared 2>/dev/null || true)"

if [ -z "$MODE" ]; then
  echo "================================================================"
  echo "  Ops MCP Hub Cloudflare Tunnel 傻瓜式配置向导 (无公网 IP 穿透)"
  echo "================================================================"
  echo "当前配置文件:  $ENV_FILE"
  echo "当前本地监听:  ${CUR_HOST:-127.0.0.1}:${CUR_PORT:-8787}"
  echo "当前隧道模式:  ${CUR_TUNNEL:-off} (protocol=${CUR_PROTOCOL:-http2})"
  echo "当前公网地址:  ${CUR_PUBLIC_URL:-自动识别 / 未设置}"
  if [ -n "$DETECTED_BIN" ]; then
    echo "cloudflared:   $DETECTED_BIN ($("$DETECTED_BIN" --version 2>&1 | head -n 1 || true))"
  else
    echo "cloudflared:   未安装（向导将自动下载安装）"
  fi
  echo ""
  echo "请选择 Cloudflare 隧道方式："
  echo "  1) [最推荐 · 固定域名] 粘贴 Zero Trust Token（自动识别后台绑定的域名）"
  echo "  2) [免进后台 · 固定域名] 浏览器点一下授权，自动创建隧道并配置 DNS"
  echo "  3) [零配置体验] 临时免费 Quick 隧道（免账号免域名，生成 *.trycloudflare.com）"
  echo "  4) 仅下载 / 更新 cloudflared 二进制"
  echo "  5) 关闭 Cloudflare 隧道"
  echo ""
  CHOICE=""
  prompt_read "请输入选项 [1-5] (默认 1): " CHOICE
  CHOICE="${CHOICE:-1}"
  case "$CHOICE" in
    1) MODE="token" ;;
    2) MODE="auto-login" ;;
    3) MODE="quick" ;;
    4) MODE="install-only" ;;
    5) MODE="disable" ;;
    *)
      echo "[cf-tunnel] 无效选项: $CHOICE" >&2
      exit 1
      ;;
  esac
fi

if [ "$MODE" = "install-only" ]; then
  if [ -n "$DETECTED_BIN" ] && [ -z "$DOWNLOAD_URL" ] && [ -z "$BIN_PATH" ]; then
    echo "[cf-tunnel] cloudflared 已安装: $DETECTED_BIN"
    "$DETECTED_BIN" --version || true
  else
    install_cloudflared >/dev/null
  fi
  exit 0
fi

if [ "$MODE" = "disable" ]; then
  USE_PORT="${PORT:-${CUR_PORT:-8787}}"
  upsert_env_vars \
    "MCP_HUB_CF_TUNNEL=off" \
    "MCP_HUB_CF_TUNNEL_TOKEN=" \
    "MCP_HUB_CF_TUNNEL_CONFIG="
  echo "[cf-tunnel] 已关闭 Cloudflare 隧道。"
  restart_and_verify "off" "$USE_PORT"
  exit 0
fi

if [ -n "$PROTOCOL" ]; then
  case "$PROTOCOL" in
    auto|http2|quic) ;;
    *) echo "[cf-tunnel] Error: invalid --protocol '$PROTOCOL' (expected: auto, http2, quic)" >&2; exit 1 ;;
  esac
fi
if [ -n "$EDGE_IP" ]; then
  case "$EDGE_IP" in
    auto|4|6) ;;
    *) echo "[cf-tunnel] Error: invalid --edge-ip '$EDGE_IP' (expected: auto, 4, 6)" >&2; exit 1 ;;
  esac
fi

RESOLVED_BIN="$(ensure_cloudflared)"

USE_PORT="${PORT:-${CUR_PORT:-8787}}"
if [ -z "$PORT" ] && [ "$AUTO_DEFAULTS" != "1" ] && has_tty; then
  INPUT_PORT=""
  prompt_read "本地 Hub 监听端口 (直接回车默认 ${USE_PORT}): " INPUT_PORT
  USE_PORT="${INPUT_PORT:-$USE_PORT}"
fi

if [ -z "$HOST" ]; then
  if [ "$AUTO_DEFAULTS" = "1" ]; then
    HOST="127.0.0.1"
  elif has_tty; then
    INPUT_HOST=""
    prompt_read "本地监听地址 (直接回车默认 127.0.0.1 仅本机回源更安全，局域网直连可填 0.0.0.0): " INPUT_HOST
    HOST="${INPUT_HOST:-127.0.0.1}"
  else
    HOST="${CUR_HOST:-127.0.0.1}"
  fi
fi

if [ -z "$PROTOCOL" ]; then
  DEFAULT_PROTO="${CUR_PROTOCOL:-http2}"
  if [ "$AUTO_DEFAULTS" = "1" ]; then
    PROTOCOL="$DEFAULT_PROTO"
  elif has_tty; then
    INPUT_PROTO=""
    prompt_read "隧道协议 [http2/auto/quic] (国内/内网推荐直接回车选 ${DEFAULT_PROTO}): " INPUT_PROTO
    PROTOCOL="${INPUT_PROTO:-$DEFAULT_PROTO}"
  else
    PROTOCOL="${CUR_PROTOCOL:-http2}"
  fi
fi
case "$PROTOCOL" in
  auto|http2|quic) ;;
  *) echo "[cf-tunnel] Error: invalid protocol '$PROTOCOL' (expected: auto, http2, quic)" >&2; exit 1 ;;
esac

EDGE_IP="${EDGE_IP:-${CUR_EDGE_IP:-auto}}"

LOCAL_SCHEME="http"
if [ -n "$CUR_TLS_CERT" ] || [ "$CUR_TLS_SELF" = "1" ] || [ "$CUR_TLS_SELF" = "true" ]; then
  LOCAL_SCHEME="https"
fi

if [ "$MODE" = "quick" ]; then
  PUBLIC_URL=""
  if [ -n "$DOMAIN" ]; then
    PUBLIC_URL="$(normalize_public_url "$DOMAIN")"
  fi
  upsert_env_vars \
    "MCP_HUB_HOST=$HOST" \
    "MCP_HUB_PORT=$USE_PORT" \
    "MCP_HUB_PUBLIC_URL=$PUBLIC_URL" \
    "MCP_HUB_CF_TUNNEL=quick" \
    "MCP_HUB_CF_TUNNEL_TOKEN=" \
    "MCP_HUB_CF_TUNNEL_CONFIG=" \
    "MCP_HUB_CF_TUNNEL_PROTOCOL=$PROTOCOL" \
    "MCP_HUB_CF_TUNNEL_EDGE_IP_VERSION=$EDGE_IP" \
    "MCP_HUB_CF_TUNNEL_BIN=$RESOLVED_BIN"

  echo ""
  echo "[cf-tunnel] 已配置临时免费 Quick 隧道（protocol=${PROTOCOL}）。"
  restart_and_verify "quick" "$USE_PORT"
  echo ""
  echo "提示：Quick 隧道每次重启会分配新的 *.trycloudflare.com 随机地址，适合临时排障或快速体验；长期稳定访问请使用固定域名模式。"
  exit 0
fi

if [ "$MODE" = "token" ]; then
  if [ -z "$TOKEN" ] && has_tty; then
    LOCAL_SCHEME_UPPER="$(printf '%s' "$LOCAL_SCHEME" | tr '[:lower:]' '[:upper:]')"
    echo ""
    echo "请在 Cloudflare Zero Trust 后台获取 Token（只需操作一次）："
    echo "  1. 打开 https://one.dash.cloudflare.com/ -> Networks -> Tunnels -> Create a tunnel (Cloudflared)"
    echo "  2. 复制安装页的 Token（直接粘贴整段 'cloudflared service install eyJ...' 也会自动提取）"
    echo "  3. 在 Public Hostname 绑定你的域名，Service 选 ${LOCAL_SCHEME_UPPER}，URL 填 127.0.0.1:${USE_PORT}"
    if [ "$LOCAL_SCHEME" = "https" ]; then
      echo "     (注意：本地开启了原生 TLS，请在 Additional application settings -> TLS 勾选 No TLS Verify)"
    fi
    echo ""
    prompt_read "请粘贴 Cloudflare Tunnel Token: " TOKEN
  fi

  CLEAN_TOKEN="$(extract_clean_token "$TOKEN")"
  if [ -z "$CLEAN_TOKEN" ]; then
    echo "[cf-tunnel] Error: Cloudflare Tunnel Token 不能为空。" >&2
    exit 1
  fi

  TID="$(inspect_token_id "$CLEAN_TOKEN")"
  if [ -n "$TID" ]; then
    echo "[cf-tunnel] 已识别 Tunnel ID: ${TID}"
  else
    echo "[cf-tunnel] Warning: Token 未匹配标准 Base64 JSON 格式，仍将继续保存，请确认粘贴完整。" >&2
  fi

  if [ -z "$DOMAIN" ] && [ "$AUTO_DEFAULTS" != "1" ] && has_tty; then
    prompt_read "固定访问域名 (直接回车自动从 Cloudflare 后台路由识别，也可手动填如 ops.example.com): " DOMAIN
  fi

  PUBLIC_URL=""
  if [ -n "$DOMAIN" ]; then
    PUBLIC_URL="$(normalize_public_url "$DOMAIN")"
  elif [ "$AUTO_DEFAULTS" != "1" ] && [ -n "$CUR_PUBLIC_URL" ]; then
    # Keep empty so Hub auto-discovers the domain bound to the newly pasted token
    PUBLIC_URL=""
  fi

  upsert_env_vars \
    "MCP_HUB_HOST=$HOST" \
    "MCP_HUB_PORT=$USE_PORT" \
    "MCP_HUB_PUBLIC_URL=$PUBLIC_URL" \
    "MCP_HUB_CF_TUNNEL=token" \
    "MCP_HUB_CF_TUNNEL_TOKEN=$CLEAN_TOKEN" \
    "MCP_HUB_CF_TUNNEL_CONFIG=" \
    "MCP_HUB_CF_TUNNEL_PROTOCOL=$PROTOCOL" \
    "MCP_HUB_CF_TUNNEL_EDGE_IP_VERSION=$EDGE_IP" \
    "MCP_HUB_CF_TUNNEL_BIN=$RESOLVED_BIN"

  echo ""
  echo "[cf-tunnel] 已配置固定域名 Token 隧道（protocol=${PROTOCOL}）。"
  restart_and_verify "token" "$USE_PORT"
  exit 0
fi

if [ "$MODE" = "auto-login" ]; then
  if [ -z "$DOMAIN" ] && has_tty; then
    echo ""
    echo "浏览器授权模式会自动完成：创建隧道 -> 绑定 DNS CNAME -> 生成本地配置并启动（免进 Zero Trust 后台）。"
    prompt_read "请输入要绑定的固定域名 (需已托管在你的 Cloudflare 账号，例如 ops.example.com): " DOMAIN
  fi

  DOMAIN_HOST="$(normalize_bare_hostname "$DOMAIN")"
  if [ -z "$DOMAIN_HOST" ]; then
    echo "[cf-tunnel] Error: 必须提供有效的固定域名（例如 ops.example.com）。" >&2
    exit 1
  fi

  if [ -z "$CF_CONFIG_DIR" ]; then
    if [ "$(id -u)" -eq 0 ]; then
      CF_CONFIG_DIR="/etc/ops-mcp-hub/cloudflared"
    else
      CF_CONFIG_DIR="${INSTALL_DIR}/.cloudflared"
    fi
  fi
  mkdir -p "$CF_CONFIG_DIR"
  chmod 700 "$CF_CONFIG_DIR" 2>/dev/null || true

  ORIGINCERT="${CF_CONFIG_DIR}/cert.pem"
  HOME_CERT="${HOME:-/root}/.cloudflared/cert.pem"

  if [ ! -f "$ORIGINCERT" ]; then
    if [ -f "$HOME_CERT" ]; then
      REUSE_CERT="y"
      if has_tty && [ "$AUTO_DEFAULTS" != "1" ]; then
        prompt_read "检测到本机已有 Cloudflare 授权证书 (${HOME_CERT})，是否直接复用？[Y/n] (默认 Y): " REUSE_CERT
        REUSE_CERT="${REUSE_CERT:-y}"
      fi
      case "$REUSE_CERT" in
        [nN]*)
          rm -f "$HOME_CERT"
          ;;
        *)
          cp "$HOME_CERT" "$ORIGINCERT"
          chmod 600 "$ORIGINCERT" 2>/dev/null || true
          ;;
      esac
    fi
  fi

  if [ ! -f "$ORIGINCERT" ]; then
    echo ""
    echo "=== 第 1 步：Cloudflare 浏览器一键授权 ==="
    echo "1. 复制下方即将出现的 https://dash.cloudflare.com/... 链接，在电脑或手机浏览器中打开"
    echo "2. 选择包含 ${DOMAIN_HOST} 的根域名，点击「Authorize（授权）」"
    echo "3. 授权完成后此终端会自动继续，无需手动关闭！"
    echo ""
    if ! "$RESOLVED_BIN" --no-autoupdate tunnel login; then
      echo "[cf-tunnel] Error: Cloudflare 浏览器授权失败或已取消。" >&2
      exit 1
    fi
    if [ -f "$HOME_CERT" ]; then
      cp "$HOME_CERT" "$ORIGINCERT"
      chmod 600 "$ORIGINCERT" 2>/dev/null || true
    elif [ ! -f "$ORIGINCERT" ]; then
      echo "[cf-tunnel] Error: 授权完成但未找到 cert.pem（预期路径: ${HOME_CERT}）。" >&2
      exit 1
    fi
  fi

  echo ""
  echo "=== 第 2 步：自动创建隧道并配置 DNS (${DOMAIN_HOST}) ==="
  SLUG="$(printf '%s' "$DOMAIN_HOST" | tr -c 'a-zA-Z0-9-' '-' | sed 's/^-*//;s/-*$//' | cut -c1-32)"
  RAND_SFX="$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
  TUNNEL_NAME="ops-mcp-hub-${SLUG:-srv}-${RAND_SFX}"
  CRED_FILE="${CF_CONFIG_DIR}/${TUNNEL_NAME}.json"

  set +e
  CREATE_OUT="$(TUNNEL_ORIGIN_CERT="$ORIGINCERT" "$RESOLVED_BIN" --no-autoupdate tunnel create --credentials-file "$CRED_FILE" "$TUNNEL_NAME" 2>&1)"
  CREATE_RC=$?
  if [ "$CREATE_RC" -ne 0 ]; then
    # Fallback for cloudflared builds that place credentials in ~/.cloudflared/<uuid>.json by default
    CREATE_OUT="$(TUNNEL_ORIGIN_CERT="$ORIGINCERT" "$RESOLVED_BIN" --no-autoupdate tunnel create "$TUNNEL_NAME" 2>&1)"
    CREATE_RC=$?
  fi
  set -e
  if [ "$CREATE_RC" -ne 0 ]; then
    echo "[cf-tunnel] Error: 创建 Cloudflare 隧道失败：" >&2
    echo "$CREATE_OUT" >&2
    exit 1
  fi

  TUNNEL_UUID="$(extract_uuid "$CREATE_OUT")"
  if [ -n "$TUNNEL_UUID" ] && [ ! -f "$CRED_FILE" ] && [ -f "${HOME:-/root}/.cloudflared/${TUNNEL_UUID}.json" ]; then
    cp "${HOME:-/root}/.cloudflared/${TUNNEL_UUID}.json" "$CRED_FILE"
  fi
  chmod 600 "$CRED_FILE" 2>/dev/null || true

  if [ -z "$TUNNEL_UUID" ] && [ -f "$CRED_FILE" ]; then
    TUNNEL_UUID="$(python3 - "$CRED_FILE" <<'PY'
import json, sys
try:
    obj = json.load(open(sys.argv[1], encoding="utf-8"))
    print(str(obj.get("TunnelID") or ""))
except Exception:
    pass
PY
)"
  fi
  if [ -z "$TUNNEL_UUID" ] || [ ! -f "$CRED_FILE" ]; then
    echo "[cf-tunnel] Error: 隧道已创建但未能定位 Tunnel UUID 或凭证文件 (${CRED_FILE})。原始输出：" >&2
    echo "$CREATE_OUT" >&2
    exit 1
  fi
  echo "[cf-tunnel] 已创建隧道: ${TUNNEL_NAME} (UUID: ${TUNNEL_UUID})"

  set +e
  DNS_OUT="$(TUNNEL_ORIGIN_CERT="$ORIGINCERT" "$RESOLVED_BIN" --no-autoupdate tunnel route dns --overwrite-dns "$TUNNEL_UUID" "$DOMAIN_HOST" 2>&1)"
  DNS_RC=$?
  if [ "$DNS_RC" -ne 0 ]; then
    # Fallback for older cloudflared without --overwrite-dns
    DNS_OUT="$(TUNNEL_ORIGIN_CERT="$ORIGINCERT" "$RESOLVED_BIN" --no-autoupdate tunnel route dns "$TUNNEL_UUID" "$DOMAIN_HOST" 2>&1)"
    DNS_RC=$?
  fi
  set -e
  if [ "$DNS_RC" -ne 0 ]; then
    echo "[cf-tunnel] Error: 自动写入 DNS CNAME 记录 (${DOMAIN_HOST}) 失败：" >&2
    echo "$DNS_OUT" >&2
    exit 1
  fi
  echo "[cf-tunnel] 已自动配置 DNS 解析: ${DOMAIN_HOST} -> ${TUNNEL_UUID}.cfargotunnel.com"

  CONFIG_YML="${CF_CONFIG_DIR}/config.yml"
  if [ "$LOCAL_SCHEME" = "https" ]; then
    cat > "$CONFIG_YML" <<EOF
tunnel: ${TUNNEL_UUID}
credentials-file: ${CRED_FILE}

ingress:
  - hostname: ${DOMAIN_HOST}
    service: https://127.0.0.1:${USE_PORT}
    originRequest:
      noTLSVerify: true
  - service: http_status:404
EOF
  else
    cat > "$CONFIG_YML" <<EOF
tunnel: ${TUNNEL_UUID}
credentials-file: ${CRED_FILE}

ingress:
  - hostname: ${DOMAIN_HOST}
    service: http://127.0.0.1:${USE_PORT}
  - service: http_status:404
EOF
  fi
  chmod 600 "$CONFIG_YML" 2>/dev/null || true

  "$RESOLVED_BIN" --no-autoupdate tunnel --config "$CONFIG_YML" ingress validate >/dev/null 2>&1 || true

  PUBLIC_URL="https://${DOMAIN_HOST}"
  upsert_env_vars \
    "MCP_HUB_HOST=$HOST" \
    "MCP_HUB_PORT=$USE_PORT" \
    "MCP_HUB_PUBLIC_URL=$PUBLIC_URL" \
    "MCP_HUB_CF_TUNNEL=config" \
    "MCP_HUB_CF_TUNNEL_CONFIG=$CONFIG_YML" \
    "MCP_HUB_CF_TUNNEL_TOKEN=" \
    "MCP_HUB_CF_TUNNEL_PROTOCOL=$PROTOCOL" \
    "MCP_HUB_CF_TUNNEL_EDGE_IP_VERSION=$EDGE_IP" \
    "MCP_HUB_CF_TUNNEL_BIN=$RESOLVED_BIN"

  echo ""
  echo "[cf-tunnel] 已生成本地隧道配置 ${CONFIG_YML}（protocol=${PROTOCOL}）。"
  restart_and_verify "config" "$USE_PORT"
  exit 0
fi
