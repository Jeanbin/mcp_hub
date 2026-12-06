#!/bin/sh
set -eu

DEFAULT_HUB_URL="__HUB_URL__"
HUB="$DEFAULT_HUB_URL"
CODE=""
NAME=""
IDLE=""
FOREGROUND="0"
INSECURE="0"

while [ $# -gt 0 ]; do
  case "$1" in
    --code) CODE="${2:-}"; shift 2 ;;
    --name) NAME="${2:-}"; shift 2 ;;
    --idle) IDLE="${2:-}"; shift 2 ;;
    --hub) HUB="${2:-$HUB}"; shift 2 ;;
    --foreground) FOREGROUND="1"; shift 1 ;;
    --insecure) INSECURE="1"; shift 1 ;;
    *)
      echo "[ops-agent] Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

HUB="${HUB%/}"
if [ -z "$CODE" ]; then
  echo "[ops-agent] Error: --code <join_code> is required." >&2
  exit 1
fi

if command -v curl >/dev/null 2>&1; then
  DL_TOOL="curl"
elif command -v wget >/dev/null 2>&1; then
  DL_TOOL="wget"
else
  echo "[ops-agent] Error: neither curl nor wget is installed." >&2
  exit 1
fi

download_file() {
  _url="$1"
  _dest="$2"
  if [ "$DL_TOOL" = "curl" ]; then
    if [ "$INSECURE" = "1" ]; then
      curl -fsSL -k "$_url" -o "$_dest"
    else
      curl -fsSL "$_url" -o "$_dest"
    fi
  else
    if [ "$INSECURE" = "1" ]; then
      wget -q --no-check-certificate -O "$_dest" "$_url"
    else
      wget -q -O "$_dest" "$_url"
    fi
  fi
}

check_py() {
  _bin="$1"
  command -v "$_bin" >/dev/null 2>&1 || return 1
  "$_bin" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' >/dev/null 2>&1
}

check_node() {
  command -v node >/dev/null 2>&1 || return 1
  node -e 'process.exit(parseInt(process.versions.node.split(".")[0], 10) >= 14 ? 0 : 1)' >/dev/null 2>&1
}

WORKDIR="/tmp/ops-agent-$$"
mkdir -p "$WORKDIR"
chmod 700 "$WORKDIR" 2>/dev/null || true

RUNTIME=""
AGENT_FILE=""
RUNNER=""

if check_py python3; then
  RUNTIME="python3"
  AGENT_FILE="agent.py"
  RUNNER="python3"
elif check_py python; then
  RUNTIME="python"
  AGENT_FILE="agent.py"
  RUNNER="python"
elif check_node; then
  RUNTIME="node"
  AGENT_FILE="agent.mjs"
  RUNNER="node"
elif command -v base64 >/dev/null 2>&1; then
  RUNTIME="sh"
  AGENT_FILE="agent.sh"
  RUNNER="/bin/sh"
else
  echo "[ops-agent] Error: no supported runtime (python3>=3.7, node>=14, or sh+base64)." >&2
  rm -rf "$WORKDIR"
  exit 1
fi

AGENT_PATH="${WORKDIR}/${AGENT_FILE}"
if ! download_file "${HUB}/dl/${AGENT_FILE}" "$AGENT_PATH"; then
  echo "[ops-agent] Error: failed to download ${HUB}/dl/${AGENT_FILE}" >&2
  rm -rf "$WORKDIR"
  exit 1
fi
chmod 700 "$AGENT_PATH" 2>/dev/null || true

set -- --hub "$HUB" --code "$CODE" --workdir "$WORKDIR"
if [ -n "$IDLE" ]; then
  set -- "$@" --idle "$IDLE"
fi
if [ -n "$NAME" ]; then
  set -- "$@" --name "$NAME"
fi
if [ "$INSECURE" = "1" ]; then
  set -- "$@" --insecure
fi

if [ "$FOREGROUND" = "1" ]; then
  _rc=0
  "$RUNNER" "$AGENT_PATH" "$@" || _rc=$?
  rm -rf "$WORKDIR"
  exit "$_rc"
fi

LOG_FILE="${WORKDIR}/agent.log"
PID_FILE="${WORKDIR}/agent.pid"

if command -v nohup >/dev/null 2>&1; then
  nohup "$RUNNER" "$AGENT_PATH" "$@" </dev/null >"$LOG_FILE" 2>&1 &
else
  "$RUNNER" "$AGENT_PATH" "$@" </dev/null >"$LOG_FILE" 2>&1 &
fi
AGENT_PID=$!
echo "$AGENT_PID" > "$PID_FILE"

if sleep 0.2 2>/dev/null; then
  SLEEP_STEP="0.2"
  MAX_TRIES=80
else
  SLEEP_STEP="1"
  MAX_TRIES=16
fi

TRIES=0
REG_LINE=""
while [ "$TRIES" -lt "$MAX_TRIES" ]; do
  if [ -f "$LOG_FILE" ]; then
    REG_LINE=$(grep '^REGISTERED ' "$LOG_FILE" 2>/dev/null | head -n 1 || true)
    if [ -n "$REG_LINE" ]; then
      break
    fi
  fi
  if ! kill -0 "$AGENT_PID" 2>/dev/null; then
    break
  fi
  TRIES=$((TRIES + 1))
  sleep "$SLEEP_STEP"
done

if [ -z "$REG_LINE" ] && [ -f "$LOG_FILE" ]; then
  REG_LINE=$(grep '^REGISTERED ' "$LOG_FILE" 2>/dev/null | head -n 1 || true)
fi

if [ -n "$REG_LINE" ]; then
  case "$REG_LINE" in
    *" idle="*)
      echo "[ops-agent] Connected! $REG_LINE runner=$RUNTIME pid=$AGENT_PID"
      ;;
    *)
      IDLE_DISP="${IDLE:-30}m"
      [ "$IDLE" = "0" ] && IDLE_DISP="never"
      echo "[ops-agent] Connected! $REG_LINE runner=$RUNTIME pid=$AGENT_PID idle=$IDLE_DISP"
      ;;
  esac
  echo "[ops-agent] Stop manually anytime: kill $AGENT_PID (auto-cleans $WORKDIR)"
  exit 0
fi

echo "[ops-agent] Failed to register with Hub ($HUB) [runtime=$RUNTIME dl=$DL_TOOL]. Log output:" >&2
if [ -s "$LOG_FILE" ]; then
  tail -n 20 "$LOG_FILE" >&2 || true
else
  echo "(no log output captured)" >&2
fi
kill "$AGENT_PID" 2>/dev/null || true
rm -rf "$WORKDIR"
exit 1
