#!/usr/bin/env bash
set -euo pipefail

# Zero-parameter interactive one-click installer for Ops MCP Hub + Cloudflare Tunnel.
# Supports both remote execution:
#   curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash
# and local execution inside a cloned repo:
#   bash deploy/install.sh

# Global temp dir so EXIT trap works safely under `set -u` outside main().
INSTALL_TMP_DIR=""
cleanup_install_tmp() {
  if [ -n "${INSTALL_TMP_DIR:-}" ] && [ -d "$INSTALL_TMP_DIR" ]; then
    rm -rf "$INSTALL_TMP_DIR"
  fi
}
trap cleanup_install_tmp EXIT

main() {
  local GITHUB_REPO="${GITHUB_REPO:-${MCP_HUB_GITHUB_REPO:-Jeanbin/mcp_hub}}"
  local GITHUB_TOKEN="${MCP_HUB_GITHUB_TOKEN:-}"
  local TARGET_TAG=""
  local INSTALL_DIR="${INSTALL_DIR:-}"
  local ENV_FILE="${ENV_FILE:-}"
  local SERVICE_NAME="${SERVICE_NAME:-ops-mcp-hub}"
  local CF_CONFIG_DIR="${CF_CONFIG_DIR:-}"

  local MODE=""
  local CF_TOKEN="${CF_TUNNEL_TOKEN:-}"
  local DOMAIN=""
  local PROTOCOL="${CF_TUNNEL_PROTOCOL:-}"
  local EDGE_IP="${CF_TUNNEL_EDGE_IP_VERSION:-auto}"
  local PORT="${PORT:-}"
  local BIN_PATH="${CF_TUNNEL_BIN:-}"
  local DOWNLOAD_URL=""
  local SKIP_INSTALL="0"
  local NO_RESTART="0"

  usage() {
    cat <<'EOF'
Usage:
  curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash
  bash deploy/install.sh                                  # Zero-argument interactive wizard
  bash deploy/install.sh --cf-token <TOKEN> [--domain <host>]
  bash deploy/install.sh --cf-domain <host>               # Browser OAuth auto tunnel + DNS
  bash deploy/install.sh --cf-quick                       # Zero-account free Quick Tunnel
  bash deploy/install.sh --direct [--port 8787]           # Direct deploy (no tunnel)

Options:
  --cf-token <token>      Install with Cloudflare Named Tunnel Token
  --cf-domain <host>      Install with browser OAuth auto tunnel + DNS for <host>
  --cf-quick              Install with free ephemeral Cloudflare Quick Tunnel
  --direct                Install without Cloudflare Tunnel (public IP mode)
  --domain <host|url>     Optional explicit domain override
  --protocol <proto>      Tunnel protocol: http2 (default for tunnels), auto, quic
  --edge-ip <ver>         Tunnel edge IP version: auto, 4, 6
  --port <port>           Local listen port (default: 8787)
  --bin <path>            Explicit cloudflared binary path
  --download-url <url>    Custom cloudflared download URL / mirror
  --skip-install          Skip automatic cloudflared download
  --repo <owner/repo>     GitHub repo for remote install (default: Jeanbin/mcp_hub)
  --version <tag>         Specific GitHub release tag (default: latest release)
  --install-dir <path>    Install directory (default: /opt/ops-mcp-hub or ~/.local/ops-mcp-hub)
  --env-file <path>       Env file path (default: /etc/ops-mcp-hub.env or ~/.config/ops-mcp-hub/hub.env)
  --config-dir <path>     Cloudflare OAuth config directory
  --no-restart            Install & configure without starting/restarting service
  -h, --help              Show this help message
EOF
  }

  while [ $# -gt 0 ]; do
    case "$1" in
      --cf-token) MODE="token"; CF_TOKEN="${2:-}"; shift 2 ;;
      --cf-domain) MODE="auto-login"; DOMAIN="${2:-}"; shift 2 ;;
      --cf-quick) MODE="quick"; shift 1 ;;
      --direct) MODE="direct"; shift 1 ;;
      --domain) DOMAIN="${2:-}"; shift 2 ;;
      --protocol) PROTOCOL="${2:-}"; shift 2 ;;
      --edge-ip) EDGE_IP="${2:-}"; shift 2 ;;
      --port) PORT="${2:-}"; shift 2 ;;
      --bin) BIN_PATH="${2:-}"; shift 2 ;;
      --download-url) DOWNLOAD_URL="${2:-}"; shift 2 ;;
      --skip-install) SKIP_INSTALL="1"; shift 1 ;;
      --repo) GITHUB_REPO="${2:-}"; shift 2 ;;
      --version) TARGET_TAG="${2:-}"; shift 2 ;;
      --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
      --env-file) ENV_FILE="${2:-}"; shift 2 ;;
      --config-dir) CF_CONFIG_DIR="${2:-}"; shift 2 ;;
      --no-restart) NO_RESTART="1"; shift 1 ;;
      -h|--help) usage; exit 0 ;;
      *)
        echo "[install] Unknown argument: $1" >&2
        usage >&2
        exit 1
        ;;
    esac
  done

  if ! command -v python3 >/dev/null 2>&1; then
    echo "[install] Error: 需要 python3（Python 3.10+），请先安装 python3 后重试。" >&2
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

  # Default paths cleanly for both root and non-root users
  if [ -z "$INSTALL_DIR" ]; then
    if [ "$(id -u)" -eq 0 ] || [ -w /opt ]; then
      INSTALL_DIR="/opt/ops-mcp-hub"
    else
      INSTALL_DIR="${HOME}/.local/ops-mcp-hub"
    fi
  fi
  if [ -z "$ENV_FILE" ]; then
    if [ "$(id -u)" -eq 0 ] || [ -w /etc ]; then
      ENV_FILE="/etc/ops-mcp-hub.env"
    else
      ENV_FILE="${HOME}/.config/ops-mcp-hub/hub.env"
    fi
  fi

  # Interactive menu when invoked with no mode flag
  if [ -z "$MODE" ]; then
    if ! has_tty; then
      echo "[install] 未检测到交互终端；请指定模式参数（例如 --cf-quick / --cf-token <TOKEN> / --cf-domain <HOST> / --direct）。" >&2
      exit 1
    fi
    echo "================================================================"
    echo "  Ops MCP Hub 一键傻瓜式安装向导"
    echo "================================================================"
    echo "安装目录:  ${INSTALL_DIR}"
    echo "配置文件:  ${ENV_FILE}"
    echo ""
    echo "请选择部署网络方式："
    echo "  1) [最省心 · 固定域名] Cloudflare 隧道 — 粘贴 Token（无需公网 IP，自动识别域名）"
    echo "  2) [免进后台 · 固定域名] Cloudflare 隧道 — 浏览器点一下授权，自动建隧道与 DNS"
    echo "  3) [零配置体验] Cloudflare 临时免费隧道（免账号免域名，生成 *.trycloudflare.com）"
    echo "  4) [普通部署] 直接监听端口（服务器已有公网 IP，不启用隧道）"
    echo ""
    local CHOICE=""
    prompt_read "请输入选项 [1-4] (默认 1): " CHOICE
    CHOICE="${CHOICE:-1}"
    case "$CHOICE" in
      1) MODE="token" ;;
      2) MODE="auto-login" ;;
      3) MODE="quick" ;;
      4) MODE="direct" ;;
      *)
        echo "[install] 无效选项: $CHOICE" >&2
        exit 1
        ;;
    esac

    case "$MODE" in
      token)
        echo ""
        echo "提示：在 Cloudflare Zero Trust (https://one.dash.cloudflare.com/) -> Networks -> Tunnels 创建隧道，"
        echo "将 Public Hostname 指向 HTTP 127.0.0.1:${PORT:-8787}，然后复制 Token（整段 cloudflared service install ... 也行）。"
        echo ""
        prompt_read "请粘贴 Cloudflare Tunnel Token: " CF_TOKEN
        if [ -z "${CF_TOKEN//[[:space:]]/}" ]; then
          echo "[install] Error: Token 不能为空。" >&2
          exit 1
        fi
        ;;
      auto-login)
        echo ""
        echo "提示：待会终端会输出一个 Cloudflare 官方链接，在手机或电脑浏览器点一下「Authorize」即可自动完成建隧道与配 DNS。"
        prompt_read "请输入要绑定的固定域名 (例如 ops.example.com): " DOMAIN
        if [ -z "${DOMAIN//[[:space:]]/}" ]; then
          echo "[install] Error: 固定域名不能为空。" >&2
          exit 1
        fi
        ;;
      quick)
        echo ""
        echo "[install] 已选择临时免费 Cloudflare Quick 隧道，全程免配置自动完成！"
        ;;
      direct)
        if [ -z "$PORT" ]; then
          local INPUT_PORT=""
          prompt_read "请输入监听端口 (直接回车默认 8787): " INPUT_PORT
          PORT="${INPUT_PORT:-8787}"
        fi
        ;;
    esac
  fi

  PORT="${PORT:-8787}"
  if [ -z "$PROTOCOL" ]; then
    PROTOCOL="http2"
  fi

  # Locate local repo files or download latest release from GitHub
  local SRC_ROOT=""
  local SCRIPT_PATH="${BASH_SOURCE[0]:-}"
  if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
    local CAND_ROOT
    CAND_ROOT="$(cd "$(dirname "$SCRIPT_PATH")/.." && pwd)"
    if [ -f "$CAND_ROOT/hub.py" ] && [ -f "$CAND_ROOT/deploy/deploy_server.sh" ] && [ -f "$CAND_ROOT/deploy/setup_cf_tunnel.sh" ]; then
      SRC_ROOT="$CAND_ROOT"
      echo "[install] 检测到本地代码仓库: ${SRC_ROOT}"
    fi
  fi

  normalize_tree_scripts() {
    local root_dir="$1"
    python3 - "$root_dir" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
for p in root.rglob("*.sh"):
    try:
        raw = p.read_bytes()
        if b"\r\n" in raw or b"\r" in raw:
            p.write_bytes(raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n"))
    except Exception:
        pass
PY
  }

  download_and_extract() {
    local url="$1"
    local dest_sub="$2"
    local archive="${INSTALL_TMP_DIR}/${dest_sub}.tar.gz"
    local out_dir="${INSTALL_TMP_DIR}/${dest_sub}"
    mkdir -p "$out_dir"
    if command -v curl >/dev/null 2>&1; then
      curl -fSL "$url" -o "$archive"
    elif command -v wget >/dev/null 2>&1; then
      wget -qO "$archive" "$url"
    else
      echo "[install] Error: 需要 curl 或 wget 来下载安装包。" >&2
      return 1
    fi
    tar -xzf "$archive" -C "$out_dir"
    local hub_match
    hub_match="$(find "$out_dir" -maxdepth 3 -name hub.py | head -n 1 || true)"
    if [ -z "$hub_match" ]; then
      return 1
    fi
    local extracted_root
    extracted_root="$(dirname "$hub_match")"
    normalize_tree_scripts "$extracted_root"
    echo "$extracted_root"
  }

  if [ -z "$SRC_ROOT" ]; then
    INSTALL_TMP_DIR="$(mktemp -d)"
    echo "[install] 正在从 GitHub (${GITHUB_REPO}) 拉取安装包..."

    local DL_URL=""
    local API_URL="https://api.github.com/repos/${GITHUB_REPO}/releases/latest"
    if [ -n "$TARGET_TAG" ]; then
      API_URL="https://api.github.com/repos/${GITHUB_REPO}/releases/tags/${TARGET_TAG}"
    fi

    DL_URL="$(python3 - "$API_URL" "$GITHUB_TOKEN" "$GITHUB_REPO" "$TARGET_TAG" <<'PY'
import json, sys, urllib.request
api_url, tok, repo, tag = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
hdrs = {"Accept": "application/vnd.github+json", "User-Agent": "ops-mcp-hub-installer"}
if tok:
    hdrs["Authorization"] = f"Bearer {tok}"
dl = ""
try:
    with urllib.request.urlopen(urllib.request.Request(api_url, headers=hdrs), timeout=15) as r:
        rel = json.loads(r.read().decode("utf-8"))
    for a in rel.get("assets") or []:
        name = (a.get("name") or "").lower()
        if name.endswith((".tar.gz", ".tgz")):
            dl = a.get("browser_download_url") or ""
            break
    if not dl:
        dl = rel.get("tarball_url") or ""
except Exception:
    dl = ""
if not dl:
    ref = f"refs/tags/{tag}" if tag else "refs/heads/main"
    dl = f"https://github.com/{repo}/archive/{ref}.tar.gz"
print(dl)
PY
)"

    SRC_ROOT="$(download_and_extract "$DL_URL" "release" || true)"

    # If user requested Cloudflare Tunnel (and did not pin an explicit --version)
    # but the latest published GitHub Release predates setup_cf_tunnel.sh,
    # automatically fall back to main branch archive.
    if [ "$MODE" != "direct" ] && [ -z "$TARGET_TAG" ]; then
      if [ -z "$SRC_ROOT" ] || [ ! -f "$SRC_ROOT/deploy/setup_cf_tunnel.sh" ] || ! grep -q -- '--cf-tunnel' "$SRC_ROOT/hub.py" 2>/dev/null; then
        echo "[install] 最新 Release 尚未包含 Cloudflare 隧道功能，正在自动拉取 main 分支最新代码..."
        SRC_ROOT="$(download_and_extract "https://github.com/${GITHUB_REPO}/archive/refs/heads/main.tar.gz" "main" || true)"
      fi
    fi

    if [ -z "$SRC_ROOT" ] || [ ! -f "$SRC_ROOT/deploy/deploy_server.sh" ]; then
      echo "[install] Error: 下载的安装包中未找到 hub.py 或 deploy/deploy_server.sh。" >&2
      exit 1
    fi
  fi

  echo "[install] 正在安装 Ops MCP Hub 到 ${INSTALL_DIR}..."
  if [ "$MODE" = "direct" ]; then
    local DEPLOY_SKIP="0"
    if [ "$NO_RESTART" = "1" ]; then
      DEPLOY_SKIP="1"
    fi
    INSTALL_DIR="$INSTALL_DIR" \
    ENV_FILE="$ENV_FILE" \
    PORT="$PORT" \
    PUBLIC_URL="$DOMAIN" \
    SKIP_START="$DEPLOY_SKIP" \
      bash "$SRC_ROOT/deploy/deploy_server.sh"
    exit 0
  fi

  # Tunnel modes: lay down files, env, and systemd unit first without premature start,
  # then hand off to setup_cf_tunnel.sh to install cloudflared, configure tunnel, and start once.
  INSTALL_DIR="$INSTALL_DIR" \
  ENV_FILE="$ENV_FILE" \
  HOST="127.0.0.1" \
  PORT="$PORT" \
  SKIP_START="1" \
    bash "$SRC_ROOT/deploy/deploy_server.sh"

  local SETUP_ARGS=(
    --defaults
    --host 127.0.0.1
    --port "$PORT"
    --protocol "$PROTOCOL"
    --edge-ip "$EDGE_IP"
    --install-dir "$INSTALL_DIR"
    --env-file "$ENV_FILE"
    --service-name "$SERVICE_NAME"
  )
  if [ -n "$BIN_PATH" ]; then
    SETUP_ARGS+=(--bin "$BIN_PATH")
  fi
  if [ -n "$DOWNLOAD_URL" ]; then
    SETUP_ARGS+=(--download-url "$DOWNLOAD_URL")
  fi
  if [ -n "$CF_CONFIG_DIR" ]; then
    SETUP_ARGS+=(--config-dir "$CF_CONFIG_DIR")
  fi
  if [ "$SKIP_INSTALL" = "1" ]; then
    SETUP_ARGS+=(--skip-install)
  fi
  if [ "$NO_RESTART" = "1" ]; then
    SETUP_ARGS+=(--no-restart)
  fi

  case "$MODE" in
    token)
      SETUP_ARGS+=(--token "$CF_TOKEN")
      if [ -n "$DOMAIN" ]; then
        SETUP_ARGS+=(--domain "$DOMAIN")
      fi
      ;;
    auto-login)
      SETUP_ARGS+=(--auto-login "$DOMAIN")
      ;;
    quick)
      SETUP_ARGS+=(--quick)
      if [ -n "$DOMAIN" ]; then
        SETUP_ARGS+=(--domain "$DOMAIN")
      fi
      ;;
  esac

  bash "$INSTALL_DIR/deploy/setup_cf_tunnel.sh" "${SETUP_ARGS[@]}"
}

main "$@"
