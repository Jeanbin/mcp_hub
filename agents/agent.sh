#!/bin/sh
# Zero-dependency POSIX sh fallback agent using curl or wget + base64 (?proto=line)

HUB=""
CODE=""
NAME=""
IDLE="30"
WORKDIR=""
INSECURE="0"

while [ $# -gt 0 ]; do
  case "$1" in
    --hub) HUB="$2"; shift 2 ;;
    --code) CODE="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --idle) IDLE="$2"; shift 2 ;;
    --workdir) WORKDIR="$2"; shift 2 ;;
    --insecure) INSECURE="1"; shift 1 ;;
    *) shift 1 ;;
  esac
done

HUB="${HUB%/}"
if [ -z "$HUB" ] || [ -z "$CODE" ]; then
  echo "Usage: agent.sh --hub <url> --code <code> [--name <name>] [--idle <min>] [--workdir <dir>] [--insecure]" >&2
  exit 1
fi

STOP_REQUESTED=0
cleanup() {
  if [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
    case "$(basename "$WORKDIR")" in
      ops-agent-*) rm -rf "$WORKDIR" ;;
    esac
  fi
}
on_signal() {
  STOP_REQUESTED=1
}
trap on_signal INT TERM
trap cleanup EXIT

if command -v curl >/dev/null 2>&1; then
  HTTP_TOOL="curl"
elif command -v wget >/dev/null 2>&1; then
  HTTP_TOOL="wget"
else
  echo "REGISTER_FAILED error=neither curl nor wget found" >&2
  exit 1
fi

b64_encode_str() {
  printf '%s' "$1" | base64 | tr -d '\r\n'
}

b64_encode_file() {
  base64 < "$1" | tr -d '\r\n'
}

b64_decode_to_file() {
  if printf 'YQ==' | base64 -d >/dev/null 2>&1; then
    printf '%s' "$1" | base64 -d > "$2"
  else
    printf '%s' "$1" | base64 -D > "$2"
  fi
}

b64_decode_str() {
  if printf 'YQ==' | base64 -d >/dev/null 2>&1; then
    printf '%s' "$1" | base64 -d 2>/dev/null || true
  else
    printf '%s' "$1" | base64 -D 2>/dev/null || true
  fi
}

# http_req METHOD URL OUT_FILE BODY_FILE AUTH_TOKEN TIMEOUT
http_req() {
  _method="$1"
  _url="$2"
  _out="$3"
  _body="$4"
  _tok="$5"
  _to="$6"
  : > "$_out"

  if [ "$HTTP_TOOL" = "curl" ]; then
    _extra=""
    [ "$INSECURE" = "1" ] && _extra="-k"
    if [ -n "$_tok" ]; then
      if [ "$_method" = "POST" ]; then
        _code=$(curl -sS $_extra --max-time "$_to" -H "Authorization: Bearer $_tok" -H "Content-Type: text/plain; charset=utf-8" --data-binary "@$_body" -o "$_out" -w '%{http_code}' "$_url" 2>/dev/null || echo "000")
      else
        _code=$(curl -sS $_extra --max-time "$_to" -H "Authorization: Bearer $_tok" -o "$_out" -w '%{http_code}' "$_url" 2>/dev/null || echo "000")
      fi
    else
      if [ "$_method" = "POST" ]; then
        _code=$(curl -sS $_extra --max-time "$_to" -H "Content-Type: text/plain; charset=utf-8" --data-binary "@$_body" -o "$_out" -w '%{http_code}' "$_url" 2>/dev/null || echo "000")
      else
        _code=$(curl -sS $_extra --max-time "$_to" -o "$_out" -w '%{http_code}' "$_url" 2>/dev/null || echo "000")
      fi
    fi
    printf '%s' "$_code"
    return
  fi

  # wget fallback (BusyBox / GNU wget compatible)
  _w_extra=""
  [ "$INSECURE" = "1" ] && _w_extra="--no-check-certificate"
  _hdr_file="${TMP_DIR}/wget_hdr.txt"
  : > "$_hdr_file"
  if [ -n "$_tok" ]; then
    if [ "$_method" = "POST" ]; then
      wget -q -S -T "$_to" $_w_extra --header="Authorization: Bearer $_tok" --header="Content-Type: text/plain; charset=utf-8" --post-file="$_body" -O "$_out" "$_url" 2>"$_hdr_file" || true
    else
      wget -q -S -T "$_to" $_w_extra --header="Authorization: Bearer $_tok" -O "$_out" "$_url" 2>"$_hdr_file" || true
    fi
  else
    if [ "$_method" = "POST" ]; then
      wget -q -S -T "$_to" $_w_extra --header="Content-Type: text/plain; charset=utf-8" --post-file="$_body" -O "$_out" "$_url" 2>"$_hdr_file" || true
    else
      wget -q -S -T "$_to" $_w_extra -O "$_out" "$_url" 2>"$_hdr_file" || true
    fi
  fi
  _code=$(awk '/^  HTTP\//{c=$2} /^HTTP\//{c=$2} END{print c}' "$_hdr_file" 2>/dev/null || true)
  [ -z "$_code" ] && _code="000"
  printf '%s' "$_code"
}

kv_get() {
  _file="$1"
  _key="$2"
  awk -F= -v k="$_key" '$1==k { sub(/^[^=]*=/, ""); print; exit }' "$_file"
}

TMP_DIR="${WORKDIR:-/tmp/ops-agent-$$}"
mkdir -p "$TMP_DIR"
chmod 700 "$TMP_DIR" 2>/dev/null || true

HOST_NAME=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo "unknown")
OS_INFO=$(uname -sr 2>/dev/null || echo "Linux")
ARCH_INFO=$(uname -m 2>/dev/null || echo "unknown")
USER_NAME=$(id -un 2>/dev/null || echo "${USER:-unknown}")
CWD_B64=$(b64_encode_str "$(pwd)")

REG_BODY="${TMP_DIR}/reg_body.txt"
REG_OUT="${TMP_DIR}/reg_out.txt"
cat > "$REG_BODY" <<EOF
code=$CODE
hostname=$HOST_NAME
name=$NAME
os=$OS_INFO
arch=$ARCH_INFO
runtime=posix-sh
cwd_b64=$CWD_B64
user=$USER_NAME
idle_minutes=$IDLE
EOF

REG_CODE=$(http_req POST "${HUB}/api/agent/register?proto=line" "$REG_OUT" "$REG_BODY" "" 15)
STATUS_VAL=$(kv_get "$REG_OUT" "STATUS")
if [ "$REG_CODE" != "200" ] || [ "$STATUS_VAL" != "OK" ]; then
  ERR_VAL=$(kv_get "$REG_OUT" "ERROR")
  echo "REGISTER_FAILED status=$REG_CODE error=${ERR_VAL:-unknown}" >&2
  exit 1
fi

AGENT_ID=$(kv_get "$REG_OUT" "AGENT_ID")
AGENT_TOKEN=$(kv_get "$REG_OUT" "AGENT_TOKEN")
TARGET_NAME=$(kv_get "$REG_OUT" "TARGET_NAME")
IDLE_MIN=$(kv_get "$REG_OUT" "IDLE_MINUTES")
[ -z "$IDLE_MIN" ] && IDLE_MIN="$IDLE"
IDLE_SEC=$((IDLE_MIN * 60))
[ "$IDLE_SEC" -lt 60 ] && IDLE_SEC=60

echo "REGISTERED target=$TARGET_NAME id=$AGENT_ID runtime=posix-sh"

LAST_TASK_TS=$(date +%s)
CONSEC_ERR=0
POLL_OUT="${TMP_DIR}/poll_out.txt"
RES_BODY="${TMP_DIR}/res_body.txt"
RES_OUT="${TMP_DIR}/res_out.txt"

while [ "$STOP_REQUESTED" = "0" ]; do
  NOW_TS=$(date +%s)
  if [ $((NOW_TS - LAST_TASK_TS)) -ge "$IDLE_SEC" ]; then
    echo "IDLE_TIMEOUT exiting after ${IDLE_SEC}s"
    break
  fi

  PCODE=$(http_req GET "${HUB}/api/agent/poll?id=${AGENT_ID}&wait=25&proto=line" "$POLL_OUT" "" "$AGENT_TOKEN" 35)
  if [ "$PCODE" = "204" ]; then
    CONSEC_ERR=0
    continue
  fi
  if [ "$PCODE" = "401" ] || [ "$PCODE" = "410" ]; then
    echo "DISCONNECTED status=$PCODE"
    break
  fi
  if [ "$PCODE" != "200" ]; then
    CONSEC_ERR=$((CONSEC_ERR + 1))
    if [ "$CONSEC_ERR" -ge 12 ]; then
      echo "TOO_MANY_POLL_ERRORS exiting" >&2
      break
    fi
    sleep 3
    continue
  fi

  CONSEC_ERR=0
  TASK_ID=$(kv_get "$POLL_OUT" "TASK_ID")
  ACTION=$(kv_get "$POLL_OUT" "ACTION")
  [ -z "$TASK_ID" ] && continue

  LAST_TASK_TS=$(date +%s)
  OUT_FILE="${TMP_DIR}/task_stdout"
  ERR_FILE="${TMP_DIR}/task_stderr"
  : > "$OUT_FILE"
  : > "$ERR_FILE"
  EXIT_CODE=0
  OK_FLAG=1
  TRUNC_FLAG=0
  ERR_MSG=""

  case "$ACTION" in
    shutdown)
      cat > "$RES_BODY" <<EOF
OK=1
EXIT_CODE=0
STDOUT_B64=$(b64_encode_str "stopping")
STDERR_B64=
ERROR_B64=
EOF
      http_req POST "${HUB}/api/agent/result?proto=line&id=${AGENT_ID}&task_id=${TASK_ID}" "$RES_OUT" "$RES_BODY" "$AGENT_TOKEN" 10 >/dev/null
      echo "SHUTDOWN_BY_HUB exiting"
      break
      ;;

    exec_cmd)
      TIMEOUT_S=$(kv_get "$POLL_OUT" "TIMEOUT")
      MAX_BYTES=$(kv_get "$POLL_OUT" "MAX_BYTES")
      CWD_B64=$(kv_get "$POLL_OUT" "CWD_B64")
      CMD_B64=$(kv_get "$POLL_OUT" "CMD_B64")
      [ -z "$TIMEOUT_S" ] && TIMEOUT_S=30
      [ -z "$MAX_BYTES" ] && MAX_BYTES=32768

      CMD_STR=$(b64_decode_str "$CMD_B64")
      CWD_STR=$(b64_decode_str "$CWD_B64")
      CMD_SCRIPT="${TMP_DIR}/run_cmd.sh"
      printf '%s\n' "$CMD_STR" > "$CMD_SCRIPT"

      if [ -n "$CWD_STR" ] && [ ! -d "$CWD_STR" ]; then
        EXIT_CODE=1
        OK_FLAG=0
        ERR_MSG="cwd does not exist: $CWD_STR"
      else
        if [ -n "$CWD_STR" ]; then
          if command -v timeout >/dev/null 2>&1; then
            (cd "$CWD_STR" && timeout "$TIMEOUT_S" /bin/sh "$CMD_SCRIPT") >"$OUT_FILE" 2>"$ERR_FILE"
            EXIT_CODE=$?
          else
            (cd "$CWD_STR" && /bin/sh "$CMD_SCRIPT") >"$OUT_FILE" 2>"$ERR_FILE"
            EXIT_CODE=$?
          fi
        else
          if command -v timeout >/dev/null 2>&1; then
            timeout "$TIMEOUT_S" /bin/sh "$CMD_SCRIPT" >"$OUT_FILE" 2>"$ERR_FILE"
            EXIT_CODE=$?
          else
            /bin/sh "$CMD_SCRIPT" >"$OUT_FILE" 2>"$ERR_FILE"
            EXIT_CODE=$?
          fi
        fi
        [ "$EXIT_CODE" -ne 0 ] && OK_FLAG=0
        [ "$EXIT_CODE" -eq 124 ] && ERR_MSG="command timed out after ${TIMEOUT_S}s"
      fi

      OUT_SZ=$(wc -c < "$OUT_FILE" 2>/dev/null | tr -d ' ')
      ERR_SZ=$(wc -c < "$ERR_FILE" 2>/dev/null | tr -d ' ')
      if [ "${OUT_SZ:-0}" -gt "$MAX_BYTES" ]; then
        head -c "$MAX_BYTES" "$OUT_FILE" > "${OUT_FILE}.t" && mv "${OUT_FILE}.t" "$OUT_FILE"
        TRUNC_FLAG=1
      fi
      if [ "${ERR_SZ:-0}" -gt "$MAX_BYTES" ]; then
        head -c "$MAX_BYTES" "$ERR_FILE" > "${ERR_FILE}.t" && mv "${ERR_FILE}.t" "$ERR_FILE"
        TRUNC_FLAG=1
      fi
      ;;

    read_file)
      PATH_B64=$(kv_get "$POLL_OUT" "PATH_B64")
      TAIL_N=$(kv_get "$POLL_OUT" "TAIL_LINES")
      START_L=$(kv_get "$POLL_OUT" "START_LINE")
      END_L=$(kv_get "$POLL_OUT" "END_LINE")
      MAX_BYTES=$(kv_get "$POLL_OUT" "MAX_BYTES")
      GREP_B64=$(kv_get "$POLL_OUT" "GREP_B64")
      [ -z "$TAIL_N" ] && TAIL_N=200
      [ -z "$MAX_BYTES" ] && MAX_BYTES=65536

      FPATH=$(b64_decode_str "$PATH_B64")
      GREP_STR=$(b64_decode_str "$GREP_B64")
      if [ ! -f "$FPATH" ]; then
        OK_FLAG=0
        EXIT_CODE=1
        ERR_MSG="file not found: $FPATH"
      else
        if [ "${START_L:-0}" -gt 0 ] || [ "${END_L:-0}" -gt 0 ]; then
          [ "${START_L:-0}" -le 0 ] && START_L=1
          if [ "${END_L:-0}" -gt 0 ]; then
            sed -n "${START_L},${END_L}p" "$FPATH" > "$OUT_FILE"
          else
            sed -n "${START_L},\$p" "$FPATH" > "$OUT_FILE"
          fi
          if [ -n "$GREP_STR" ]; then
            grep -F "$GREP_STR" "$OUT_FILE" > "${OUT_FILE}.g" 2>/dev/null || true
            mv "${OUT_FILE}.g" "$OUT_FILE"
          fi
        else
          if [ -n "$GREP_STR" ]; then
            grep -F "$GREP_STR" "$FPATH" | tail -n "$TAIL_N" > "$OUT_FILE" 2>/dev/null || true
          else
            tail -n "$TAIL_N" "$FPATH" > "$OUT_FILE" 2>/dev/null || true
          fi
        fi
        OUT_SZ=$(wc -c < "$OUT_FILE" 2>/dev/null | tr -d ' ')
        if [ "${OUT_SZ:-0}" -gt "$MAX_BYTES" ]; then
          tail -c "$MAX_BYTES" "$OUT_FILE" > "${OUT_FILE}.t" && mv "${OUT_FILE}.t" "$OUT_FILE"
          TRUNC_FLAG=1
        fi
      fi
      ;;

    upload_file)
      RPATH_B64=$(kv_get "$POLL_OUT" "REMOTE_PATH_B64")
      CONTENT_B64=$(kv_get "$POLL_OUT" "CONTENT_B64")
      CHMOD_VAL=$(kv_get "$POLL_OUT" "CHMOD")
      RPATH=$(b64_decode_str "$RPATH_B64")
      if [ -z "$RPATH" ]; then
        OK_FLAG=0
        EXIT_CODE=1
        ERR_MSG="remote_path is required"
      else
        mkdir -p "$(dirname "$RPATH")" 2>/dev/null || true
        if b64_decode_to_file "$CONTENT_B64" "$RPATH"; then
          [ -n "$CHMOD_VAL" ] && chmod "$CHMOD_VAL" "$RPATH" 2>/dev/null || true
          printf 'written %s' "$RPATH" > "$OUT_FILE"
        else
          OK_FLAG=0
          EXIT_CODE=1
          ERR_MSG="failed to write $RPATH"
        fi
      fi
      ;;

    *)
      OK_FLAG=0
      EXIT_CODE=1
      ERR_MSG="unsupported action: $ACTION"
      ;;
  esac

  cat > "$RES_BODY" <<EOF
OK=$OK_FLAG
EXIT_CODE=$EXIT_CODE
TRUNCATED=$TRUNC_FLAG
STDOUT_B64=$(b64_encode_file "$OUT_FILE")
STDERR_B64=$(b64_encode_file "$ERR_FILE")
ERROR_B64=$(b64_encode_str "$ERR_MSG")
EOF
  http_req POST "${HUB}/api/agent/result?proto=line&id=${AGENT_ID}&task_id=${TASK_ID}" "$RES_OUT" "$RES_BODY" "$AGENT_TOKEN" 20 >/dev/null
done
