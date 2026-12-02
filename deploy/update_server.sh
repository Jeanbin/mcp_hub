#!/usr/bin/env bash
set -euo pipefail

# One-click update for Ops MCP Hub from GitHub Releases.
TARGET_TAG="${1:-}"
GITHUB_REPO="${GITHUB_REPO:-${MCP_HUB_GITHUB_REPO:-Jeanbin/mcp_hub}}"
INSTALL_DIR="${INSTALL_DIR:-/opt/ops-mcp-hub}"
ENV_FILE="${ENV_FILE:-/etc/ops-mcp-hub.env}"
SERVICE_NAME="${SERVICE_NAME:-ops-mcp-hub}"
GITHUB_TOKEN="${MCP_HUB_GITHUB_TOKEN:-}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[update] python3 is required." >&2
  exit 1
fi

if [ -f "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  set -a
  . "$ENV_FILE"
  set +a
  GITHUB_REPO="${MCP_HUB_GITHUB_REPO:-$GITHUB_REPO}"
  GITHUB_TOKEN="${MCP_HUB_GITHUB_TOKEN:-$GITHUB_TOKEN}"
fi

echo "[update] Checking GitHub Releases for $GITHUB_REPO ..."

if [ -f "$INSTALL_DIR/hub.py" ] && grep -q -- '--update' "$INSTALL_DIR/hub.py"; then
  ARGS=(--github-repo "$GITHUB_REPO" --update)
  if [ -n "$TARGET_TAG" ]; then
    ARGS+=(--target-version "$TARGET_TAG")
  fi
  if [ -n "$GITHUB_TOKEN" ]; then
    ARGS+=(--github-token "$GITHUB_TOKEN")
  fi
  python3 "$INSTALL_DIR/hub.py" "${ARGS[@]}"
else
  TMP_DIR=$(mktemp -d)
  trap 'rm -rf "$TMP_DIR"' EXIT
  API_URL="https://api.github.com/repos/${GITHUB_REPO}/releases/latest"
  if [ -n "$TARGET_TAG" ]; then
    API_URL="https://api.github.com/repos/${GITHUB_REPO}/releases/tags/${TARGET_TAG}"
  fi
  DL_URL=$(python3 - "$API_URL" "$GITHUB_TOKEN" <<'PY'
import json, sys, urllib.request
api_url, tok = sys.argv[1], sys.argv[2]
hdrs = {"Accept": "application/vnd.github+json", "User-Agent": "ops-mcp-hub-updater"}
if tok:
    hdrs["Authorization"] = f"Bearer {tok}"
with urllib.request.urlopen(urllib.request.Request(api_url, headers=hdrs), timeout=20) as r:
    rel = json.loads(r.read().decode("utf-8"))
dl = ""
for a in rel.get("assets") or []:
    name = (a.get("name") or "").lower()
    if name.endswith((".tar.gz", ".tgz")):
        dl = a.get("browser_download_url") or ""
        break
if not dl:
    dl = rel.get("tarball_url") or ""
print(dl)
PY
)
  if [ -z "$DL_URL" ]; then
    echo "[update] Failed to resolve release download URL." >&2
    exit 1
  fi
  curl -fsSL "$DL_URL" -o "$TMP_DIR/release.tar.gz"
  tar -xzf "$TMP_DIR/release.tar.gz" -C "$TMP_DIR"
  HUB_MATCH=$(find "$TMP_DIR" -maxdepth 2 -name hub.py | head -n 1 || true)
  SRC_ROOT=$([ -n "$HUB_MATCH" ] && dirname "$HUB_MATCH" || true)
  if [ -z "$SRC_ROOT" ]; then
    echo "[update] hub.py not found in release archive." >&2
    exit 1
  fi
  INSTALL_DIR="$INSTALL_DIR" ENV_FILE="$ENV_FILE" bash "$SRC_ROOT/deploy/deploy_server.sh"
fi

if [ -f "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  set -a
  . "$ENV_FILE"
  set +a
fi
PORT="${MCP_HUB_PORT:-8787}"
if command -v curl >/dev/null 2>&1; then
  sleep 1
  echo "[update] Health check:"
  if [ -n "${MCP_HUB_TLS_CERT:-}" ] || [ "${MCP_HUB_TLS_SELF_SIGNED:-0}" = "1" ] || [ "${MCP_HUB_TLS_SELF_SIGNED:-}" = "true" ]; then
    curl -ksS "https://127.0.0.1:${PORT}/health" || true
  else
    curl -sS "http://127.0.0.1:${PORT}/health" || true
  fi
  echo ""
fi
