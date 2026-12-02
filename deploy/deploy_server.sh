#!/usr/bin/env bash
set -euo pipefail

# One-step setup for Ops MCP Hub on Ubuntu/Debian/Alibaba Cloud Linux/CentOS.
INSTALL_DIR="${INSTALL_DIR:-/opt/ops-mcp-hub}"
ENV_FILE="${ENV_FILE:-/etc/ops-mcp-hub.env}"
PORT="${PORT:-8787}"
PUBLIC_URL="${PUBLIC_URL:-}"
TLS_CERT="${TLS_CERT:-}"
TLS_KEY="${TLS_KEY:-}"
TLS_CLIENT_CA="${TLS_CLIENT_CA:-}"
TLS_SELF_SIGNED="${TLS_SELF_SIGNED:-0}"
SERVICE_NAME="ops-mcp-hub"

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
for f in join.sh agent.py agent.mjs agent.sh; do
  cp "$SCRIPT_DIR/agents/$f" "$INSTALL_DIR/agents/$f"
  chmod +x "$INSTALL_DIR/agents/$f"
done
for f in deploy_server.sh setup_tls.sh update_server.sh Caddyfile.example nginx.conf.example Dockerfile; do
  if [ -f "$SCRIPT_DIR/deploy/$f" ]; then
    cp "$SCRIPT_DIR/deploy/$f" "$INSTALL_DIR/deploy/$f"
  fi
done
[ -f "$INSTALL_DIR/deploy/deploy_server.sh" ] && chmod +x "$INSTALL_DIR/deploy/deploy_server.sh"
[ -f "$INSTALL_DIR/deploy/setup_tls.sh" ] && chmod +x "$INSTALL_DIR/deploy/setup_tls.sh"
[ -f "$INSTALL_DIR/deploy/update_server.sh" ] && chmod +x "$INSTALL_DIR/deploy/update_server.sh"
chmod +x "$INSTALL_DIR/hub.py"

if [ ! -f "$ENV_FILE" ]; then
  TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
  cat > "$ENV_FILE" <<EOF
MCP_HUB_HOST=0.0.0.0
MCP_HUB_PORT=$PORT
MCP_HUB_TOKEN=$TOKEN
MCP_HUB_PUBLIC_URL=$PUBLIC_URL
MCP_HUB_TLS_CERT=$TLS_CERT
MCP_HUB_TLS_KEY=$TLS_KEY
MCP_HUB_TLS_CLIENT_CA=$TLS_CLIENT_CA
MCP_HUB_TLS_SELF_SIGNED=$TLS_SELF_SIGNED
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
  systemctl restart "$SERVICE_NAME"
  sleep 1
  systemctl status "$SERVICE_NAME" --no-pager -l || true
else
  echo "[deploy] systemd not active or non-root; starting in background via nohup..."
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
  nohup python3 "$INSTALL_DIR/hub.py" >/var/log/ops-mcp-hub.log 2>&1 &
  sleep 1
fi

HEALTH_PORT=$(grep -E '^MCP_HUB_PORT=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)
HEALTH_PORT="${HEALTH_PORT:-$PORT}"
HEALTH_TLS_CERT=$(grep -E '^MCP_HUB_TLS_CERT=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)
HEALTH_TLS_SELF=$(grep -E '^MCP_HUB_TLS_SELF_SIGNED=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)

echo ""
echo "=== Ops MCP Hub Ready ==="
grep -E '^(MCP_HUB_PORT|MCP_HUB_TOKEN|MCP_HUB_PUBLIC_URL|MCP_HUB_TLS_CERT|MCP_HUB_TLS_SELF_SIGNED)=' "$ENV_FILE"
if [ -n "$HEALTH_TLS_CERT" ] || [ "$HEALTH_TLS_SELF" = "1" ] || [ "$HEALTH_TLS_SELF" = "true" ]; then
  curl -ksS "https://127.0.0.1:${HEALTH_PORT}/health" || true
else
  curl -sS "http://127.0.0.1:${HEALTH_PORT}/health" || true
fi
echo ""
