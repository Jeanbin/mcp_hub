#!/usr/bin/env bash
set -euo pipefail

# One-step setup for Ops MCP Hub on Ubuntu/Debian/Alibaba Cloud Linux/CentOS.
INSTALL_DIR="${INSTALL_DIR:-/opt/ops-mcp-hub}"
ENV_FILE="${ENV_FILE:-/etc/ops-mcp-hub.env}"
HOST="${HOST:-}"
PORT="${PORT:-8787}"
PUBLIC_URL="${PUBLIC_URL:-}"
TLS_CERT="${TLS_CERT:-}"
TLS_KEY="${TLS_KEY:-}"
TLS_CLIENT_CA="${TLS_CLIENT_CA:-}"
TLS_SELF_SIGNED="${TLS_SELF_SIGNED:-0}"
CF_TUNNEL="${CF_TUNNEL:-}"
CF_TUNNEL_TOKEN="${CF_TUNNEL_TOKEN:-}"
CF_TUNNEL_CONFIG="${CF_TUNNEL_CONFIG:-}"
CF_TUNNEL_PROTOCOL="${CF_TUNNEL_PROTOCOL:-auto}"
CF_TUNNEL_EDGE_IP_VERSION="${CF_TUNNEL_EDGE_IP_VERSION:-auto}"
CF_TUNNEL_BIN="${CF_TUNNEL_BIN:-}"
SKIP_START="${SKIP_START:-0}"
SERVICE_NAME="ops-mcp-hub"

if [ -z "$CF_TUNNEL" ]; then
  if [ -n "$CF_TUNNEL_TOKEN" ]; then
    CF_TUNNEL="token"
  elif [ -n "$CF_TUNNEL_CONFIG" ]; then
    CF_TUNNEL="config"
  fi
fi
CF_TUNNEL="${CF_TUNNEL:-off}"
if [ -z "$HOST" ]; then
  if [ "$CF_TUNNEL" != "off" ] && [ "$CF_TUNNEL" != "none" ] && [ "$CF_TUNNEL" != "0" ] && [ "$CF_TUNNEL" != "false" ]; then
    HOST="127.0.0.1"
  else
    HOST="0.0.0.0"
  fi
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[deploy] python3 is required. Install python3 first." >&2
  exit 1
fi

PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')
echo "[deploy] Detected python3 $PY_VER"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$INSTALL_DIR/agents" "$INSTALL_DIR/web" "$INSTALL_DIR/deploy"
cp "$SCRIPT_DIR/hub.py" "$INSTALL_DIR/hub.py"
if [ -f "$SCRIPT_DIR/mcp_stdio_bridge.py" ]; then
  cp "$SCRIPT_DIR/mcp_stdio_bridge.py" "$INSTALL_DIR/mcp_stdio_bridge.py"
  chmod +x "$INSTALL_DIR/mcp_stdio_bridge.py"
fi
if [ -f "$SCRIPT_DIR/web/index.html" ]; then
  cp "$SCRIPT_DIR/web/index.html" "$INSTALL_DIR/web/index.html"
fi
if [ ! -f "$SCRIPT_DIR/agents/join.sh" ]; then
  echo "[deploy] Error: $SCRIPT_DIR/agents/join.sh not found." >&2
  exit 1
fi
for src in "$SCRIPT_DIR/agents/"*; do
  [ -f "$src" ] || continue
  f="$(basename "$src")"
  case "$f" in
    *.pyc|*.pyo|.*) continue ;;
  esac
  cp "$src" "$INSTALL_DIR/agents/$f"
  case "$f" in
    *.sh)
      python3 - "$INSTALL_DIR/agents/$f" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = p.read_bytes()
if b"\r" in b:
    p.write_bytes(b.replace(b"\r\n", b"\n").replace(b"\r", b"\n"))
PY
      chmod +x "$INSTALL_DIR/agents/$f"
      ;;
    *.py|*.mjs)
      chmod +x "$INSTALL_DIR/agents/$f"
      ;;
  esac
done
for f in install.sh deploy_server.sh setup_tls.sh setup_cf_tunnel.sh update_server.sh Caddyfile.example nginx.conf.example Dockerfile docker-compose.cf-tunnel.yml; do
  if [ -f "$SCRIPT_DIR/deploy/$f" ]; then
    cp "$SCRIPT_DIR/deploy/$f" "$INSTALL_DIR/deploy/$f"
    case "$f" in
      *.sh)
        python3 - "$INSTALL_DIR/deploy/$f" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = p.read_bytes()
if b"\r" in b:
    p.write_bytes(b.replace(b"\r\n", b"\n").replace(b"\r", b"\n"))
PY
        ;;
    esac
  fi
done
[ -f "$INSTALL_DIR/deploy/install.sh" ] && chmod +x "$INSTALL_DIR/deploy/install.sh"
[ -f "$INSTALL_DIR/deploy/deploy_server.sh" ] && chmod +x "$INSTALL_DIR/deploy/deploy_server.sh"
[ -f "$INSTALL_DIR/deploy/setup_tls.sh" ] && chmod +x "$INSTALL_DIR/deploy/setup_tls.sh"
[ -f "$INSTALL_DIR/deploy/setup_cf_tunnel.sh" ] && chmod +x "$INSTALL_DIR/deploy/setup_cf_tunnel.sh"
[ -f "$INSTALL_DIR/deploy/update_server.sh" ] && chmod +x "$INSTALL_DIR/deploy/update_server.sh"
chmod +x "$INSTALL_DIR/hub.py"

if [ "$CF_TUNNEL" != "off" ] && [ "$CF_TUNNEL" != "none" ] && [ "$CF_TUNNEL" != "0" ] && [ "$CF_TUNNEL" != "false" ]; then
  if [ -z "$CF_TUNNEL_BIN" ] && ! command -v cloudflared >/dev/null 2>&1 && [ ! -x "$INSTALL_DIR/.bin/cloudflared" ]; then
    echo "[deploy] Cloudflare Tunnel enabled (${CF_TUNNEL}); installing cloudflared..."
    bash "$INSTALL_DIR/deploy/setup_cf_tunnel.sh" --install-only --install-dir "$INSTALL_DIR"
  fi
fi

if [ ! -f "$ENV_FILE" ]; then
  mkdir -p "$(dirname "$ENV_FILE")"
  TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
  cat > "$ENV_FILE" <<EOF
MCP_HUB_HOST=$HOST
MCP_HUB_PORT=$PORT
MCP_HUB_TOKEN=$TOKEN
MCP_HUB_PUBLIC_URL=$PUBLIC_URL
MCP_HUB_TLS_CERT=$TLS_CERT
MCP_HUB_TLS_KEY=$TLS_KEY
MCP_HUB_TLS_CLIENT_CA=$TLS_CLIENT_CA
MCP_HUB_TLS_SELF_SIGNED=$TLS_SELF_SIGNED
MCP_HUB_CF_TUNNEL=$CF_TUNNEL
MCP_HUB_CF_TUNNEL_TOKEN=$CF_TUNNEL_TOKEN
MCP_HUB_CF_TUNNEL_CONFIG=$CF_TUNNEL_CONFIG
MCP_HUB_CF_TUNNEL_PROTOCOL=$CF_TUNNEL_PROTOCOL
MCP_HUB_CF_TUNNEL_EDGE_IP_VERSION=$CF_TUNNEL_EDGE_IP_VERSION
MCP_HUB_CF_TUNNEL_BIN=$CF_TUNNEL_BIN
MCP_HUB_READONLY=1
MCP_HUB_GITHUB_REPO=Jeanbin/mcp_hub
EOF
  chmod 600 "$ENV_FILE"
  echo "[deploy] Created $ENV_FILE with generated Bearer token."
else
  echo "[deploy] Reusing existing $ENV_FILE"
fi

if command -v systemctl >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
  cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=Ops MCP Hub
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$(command -v python3) $INSTALL_DIR/hub.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME"
  if [ "$SKIP_START" = "1" ]; then
    echo "[deploy] Installed systemd unit ${SERVICE_NAME}.service (start deferred)."
    exit 0
  fi
  systemctl restart "$SERVICE_NAME"
  sleep 1
  systemctl status "$SERVICE_NAME" --no-pager -l || true
else
  if [ "$SKIP_START" = "1" ]; then
    echo "[deploy] Files and env prepared (start deferred)."
    exit 0
  fi
  echo "[deploy] systemd not active or non-root; starting in background via nohup..."
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
  LOG_OUT="/var/log/ops-mcp-hub.log"
  if [ ! -w /var/log ]; then
    LOG_OUT="$INSTALL_DIR/ops-mcp-hub.log"
  fi
  nohup python3 "$INSTALL_DIR/hub.py" >"$LOG_OUT" 2>&1 &
  sleep 1
fi

HEALTH_PORT=$(grep -E '^MCP_HUB_PORT=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)
HEALTH_PORT="${HEALTH_PORT:-$PORT}"
HEALTH_TLS_CERT=$(grep -E '^MCP_HUB_TLS_CERT=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)
HEALTH_TLS_SELF=$(grep -E '^MCP_HUB_TLS_SELF_SIGNED=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)

echo ""
echo "=== Ops MCP Hub Ready ==="
grep -E '^(MCP_HUB_HOST|MCP_HUB_PORT|MCP_HUB_TOKEN|MCP_HUB_PUBLIC_URL|MCP_HUB_TLS_CERT|MCP_HUB_TLS_SELF_SIGNED|MCP_HUB_CF_TUNNEL|MCP_HUB_CF_TUNNEL_PROTOCOL)=' "$ENV_FILE" || true
if [ -n "$HEALTH_TLS_CERT" ] || [ "$HEALTH_TLS_SELF" = "1" ] || [ "$HEALTH_TLS_SELF" = "true" ]; then
  curl -ksS "https://127.0.0.1:${HEALTH_PORT}/health" || true
else
  curl -sS "http://127.0.0.1:${HEALTH_PORT}/health" || true
fi
echo ""
