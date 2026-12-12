#!/bin/sh
# Zero-dependency POSIX sh fallback agent using curl, wget, nc, or bash /dev/tcp + base64 (?proto=line)

HUB=""
CODE=""
NAME=""
IDLE=""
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
REGISTERED=0
cleanup() {
  if [ "$REGISTERED" = "1" ] && [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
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

TMP_DIR="${WORKDIR:-/tmp/ops-agent-$$}"
mkdir -p "$TMP_DIR"
chmod 700 "$TMP_DIR" 2>/dev/null || true
HTTP_ERR_FILE="${TMP_DIR}/http_err.txt"

HTTP_TOOL=""
WGET_POST_MODE=""
WGET_HAS_S=0
WGET_HAS_T=0
WGET_HAS_HEADER=0
WGET_HAS_NO_CHECK=0

if command -v curl >/dev/null 2>&1; then
  HTTP_TOOL="curl"
elif command -v wget >/dev/null 2>&1; then
  _wh=$(wget --help 2>&1 || true)
  case "$_wh" in
    *--post-file*) WGET_POST_MODE="post-file" ;;
    *--post-data*) WGET_POST_MODE="post-data" ;;
  esac
  case "$_wh" in *--server-response*|*"-S "*|*"-S	"*|*"-S,"*|*"[-S"*|*"-S]"*) WGET_HAS_S=1 ;; esac
  case "$_wh" in *--timeout*|*"-T "*|*"-T	"*|*"-T,"*|*"[-T"*|*"-T]"*) WGET_HAS_T=1 ;; esac
  case "$_wh" in *--header*) WGET_HAS_HEADER=1 ;; esac
  case "$_wh" in *--no-check-certificate*) WGET_HAS_NO_CHECK=1 ;; esac
  if [ -n "$WGET_POST_MODE" ] && [ "$WGET_HAS_HEADER" = "1" ]; then
    HTTP_TOOL="wget"
  fi
fi

if [ -z "$HTTP_TOOL" ]; then
  case "$HUB" in
    http://*)
      if command -v bash >/dev/null 2>&1; then
        _bt=$(bash -c 'exec 3<>/dev/tcp/127.0.0.1/0' 2>&1 || true)
        case "$_bt" in
          *"No such file or directory"*) ;;
          *) HTTP_TOOL="bash-tcp" ;;
        esac
      fi
      if [ -z "$HTTP_TOOL" ] && command -v nc >/dev/null 2>&1; then
        HTTP_TOOL="nc"
      fi
      ;;
  esac
fi

if [ -z "$HTTP_TOOL" ]; then
  echo "REGISTER_FAILED status=000 error=no supported HTTP POST client (curl missing; wget lacks --post-file/--post-data or --header)" >&2
  exit 1
fi

NC_HAS_W=0
if [ "$HTTP_TOOL" = "nc" ]; then
  _nh=$(nc --help 2>&1 || true)
  case "$_nh" in *"-w "*|*"-w	"*|*"[-w"*|*"-w]"*) NC_HAS_W=1 ;; esac
fi

TIMEOUT_MODE="none"
if command -v timeout >/dev/null 2>&1; then
  if timeout 1 true >/dev/null 2>&1; then
    TIMEOUT_MODE="gnu"
  elif timeout -t 1 true >/dev/null 2>&1; then
    TIMEOUT_MODE="busybox-t"
  fi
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
  : > "$HTTP_ERR_FILE"

  if [ "$HTTP_TOOL" = "curl" ]; then
    set -- -sS --max-time "$_to" -A "ops-agent/1.0"
    [ "$INSECURE" = "1" ] && set -- "$@" -k
    [ -n "$_tok" ] && set -- "$@" -H "Authorization: Bearer $_tok"
    if [ "$_method" = "POST" ]; then
      set -- "$@" -H "Content-Type: text/plain; charset=utf-8" --data-binary "@$_body"
    fi
    _code=$(curl "$@" -o "$_out" -w '%{http_code}' "$_url" 2>"$HTTP_ERR_FILE" || echo "000")
    [ -z "$_code" ] && _code="000"
    printf '%s' "$_code"
    return
  fi

  if [ "$HTTP_TOOL" = "wget" ]; then
    set -- -q --header="User-Agent: ops-agent/1.0"
    [ "$WGET_HAS_S" = "1" ] && set -- "$@" -S
    [ "$WGET_HAS_T" = "1" ] && set -- "$@" -T "$_to"
    [ "$INSECURE" = "1" ] && [ "$WGET_HAS_NO_CHECK" = "1" ] && set -- "$@" --no-check-certificate
    [ -n "$_tok" ] && set -- "$@" --header="Authorization: Bearer $_tok"
    if [ "$_method" = "POST" ]; then
      if [ "$WGET_POST_MODE" = "post-file" ]; then
        set -- "$@" --post-file="$_body"
      else
        _post_data=$(cat "$_body")
        set -- "$@" --post-data="$_post_data"
      fi
    fi
    _wrc=0
    wget "$@" -O "$_out" "$_url" 2>"$HTTP_ERR_FILE" || _wrc=$?
    _code=$(awk '{
      for (i = 1; i < NF; i++) {
        if ($i ~ /^HTTP\/[0-9]+\.[0-9]+$/ && $(i+1) ~ /^[0-9][0-9][0-9]$/) {
          c = $(i+1)
        }
      }
    } END { print c }' "$HTTP_ERR_FILE" 2>/dev/null || true)
    if [ -z "$_code" ] && [ "$_wrc" -eq 0 ]; then
      _code="200"
    fi
    [ -z "$_code" ] && _code="000"
    printf '%s' "$_code"
    return
  fi

  # Raw HTTP/1.0 fallback via nc or bash /dev/tcp (http:// only)
  _no_scheme="${_url#http://}"
  _host_port="${_no_scheme%%/*}"
  if [ "$_host_port" = "$_no_scheme" ]; then
    _path="/"
  else
    _path="/${_no_scheme#*/}"
  fi
  case "$_host_port" in
    *:*)
      _host="${_host_port%%:*}"
      _port="${_host_port##*:}"
      ;;
    *)
      _host="$_host_port"
      _port="80"
      ;;
  esac

  _req_file="${TMP_DIR}/raw_req.txt"
  _raw_resp="${TMP_DIR}/raw_resp.txt"
  : > "$_raw_resp"
  {
    printf '%s %s HTTP/1.0\r\n' "$_method" "$_path"
    printf 'Host: %s\r\n' "$_host_port"
    printf 'User-Agent: ops-agent/1.0\r\n'
    printf 'Connection: close\r\n'
    [ -n "$_tok" ] && printf 'Authorization: Bearer %s\r\n' "$_tok"
    if [ "$_method" = "POST" ] && [ -n "$_body" ] && [ -f "$_body" ]; then
      _clen=$(wc -c < "$_body" | tr -d ' ')
      printf 'Content-Type: text/plain; charset=utf-8\r\n'
      printf 'Content-Length: %s\r\n' "${_clen:-0}"
      printf '\r\n'
      cat "$_body"
    else
      printf '\r\n'
    fi
  } > "$_req_file"

  if [ "$HTTP_TOOL" = "nc" ]; then
    _fifo="${TMP_DIR}/nc_in.fifo"
    rm -f "$_fifo"
    if command -v mkfifo >/dev/null 2>&1 && mkfifo "$_fifo" 2>/dev/null; then
      (cat "$_req_file"; exec sleep "$_to") >"$_fifo" 2>/dev/null &
      _feed_pid=$!
      if [ "$NC_HAS_W" = "1" ]; then
        nc -w "$_to" "$_host" "$_port" <"$_fifo" >"$_raw_resp" 2>"$HTTP_ERR_FILE" || true
      else
        nc "$_host" "$_port" <"$_fifo" >"$_raw_resp" 2>"$HTTP_ERR_FILE" || true
      fi
      kill "$_feed_pid" 2>/dev/null || true
      wait "$_feed_pid" 2>/dev/null || true
      rm -f "$_fifo"
    else
      if [ "$NC_HAS_W" = "1" ]; then
        (cat "$_req_file"; sleep 3) | nc -w "$_to" "$_host" "$_port" >"$_raw_resp" 2>"$HTTP_ERR_FILE" || true
      else
        (cat "$_req_file"; sleep 3) | nc "$_host" "$_port" >"$_raw_resp" 2>"$HTTP_ERR_FILE" || true
      fi
    fi
  else
    case "$TIMEOUT_MODE" in
      gnu) timeout "$_to" bash -c 'exec 3<>"/dev/tcp/$1/$2" && cat "$3" >&3 && cat <&3 > "$4"; exec 3<&- 3>&-' _ "$_host" "$_port" "$_req_file" "$_raw_resp" 2>"$HTTP_ERR_FILE" || true ;;
      busybox-t) timeout -t "$_to" bash -c 'exec 3<>"/dev/tcp/$1/$2" && cat "$3" >&3 && cat <&3 > "$4"; exec 3<&- 3>&-' _ "$_host" "$_port" "$_req_file" "$_raw_resp" 2>"$HTTP_ERR_FILE" || true ;;
      *) bash -c 'exec 3<>"/dev/tcp/$1/$2" && cat "$3" >&3 && cat <&3 > "$4"; exec 3<&- 3>&-' _ "$_host" "$_port" "$_req_file" "$_raw_resp" 2>"$HTTP_ERR_FILE" || true ;;
    esac
  fi

  _code=$(awk 'NR==1 && $1 ~ /^HTTP\/[0-9]+\.[0-9]+$/ && $2 ~ /^[0-9][0-9][0-9]$/ { print $2; exit }' "$_raw_resp" 2>/dev/null || true)
  if [ -z "$_code" ] && [ ! -s "$HTTP_ERR_FILE" ]; then
    if [ -s "$_raw_resp" ]; then
      head -n 1 "$_raw_resp" > "$HTTP_ERR_FILE" 2>/dev/null || true
    else
      printf 'empty response from %s:%s\n' "$_host" "$_port" > "$HTTP_ERR_FILE"
    fi
  fi
  awk 'BEGIN{in_body=0} {
    sub(/\r$/, "")
    if (in_body) { print; next }
    if ($0 == "") { in_body=1 }
  }' "$_raw_resp" > "$_out" 2>/dev/null || true
  [ -z "$_code" ] && _code="000"
  printf '%s' "$_code"
}

run_cmd_script() {
  _cwd="$1"
  _tmo="$2"
  _script="$3"
  _out_f="$4"
  _err_f="$5"
  if [ -n "$_cwd" ]; then
    case "$TIMEOUT_MODE" in
      gnu) (cd "$_cwd" && timeout "$_tmo" /bin/sh "$_script") >"$_out_f" 2>"$_err_f" ;;
      busybox-t) (cd "$_cwd" && timeout -t "$_tmo" /bin/sh "$_script") >"$_out_f" 2>"$_err_f" ;;
      *) (cd "$_cwd" && /bin/sh "$_script") >"$_out_f" 2>"$_err_f" ;;
    esac
  else
    case "$TIMEOUT_MODE" in
      gnu) timeout "$_tmo" /bin/sh "$_script" >"$_out_f" 2>"$_err_f" ;;
      busybox-t) timeout -t "$_tmo" /bin/sh "$_script" >"$_out_f" 2>"$_err_f" ;;
      *) /bin/sh "$_script" >"$_out_f" 2>"$_err_f" ;;
    esac
  fi
}

kv_get() {
  _file="$1"
  _key="$2"
  awk -F= -v k="$_key" '$1==k { sub(/^[^=]*=/, ""); print; exit }' "$_file"
}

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
EOF
if [ -n "$IDLE" ]; then
  printf 'idle_minutes=%s\n' "$IDLE" >> "$REG_BODY"
fi

REG_CODE=$(http_req POST "${HUB}/api/agent/register?proto=line" "$REG_OUT" "$REG_BODY" "" 15)
STATUS_VAL=$(kv_get "$REG_OUT" "STATUS")
if [ "$REG_CODE" != "200" ] || [ "$STATUS_VAL" != "OK" ]; then
  ERR_VAL=$(kv_get "$REG_OUT" "ERROR")
  if [ -z "$ERR_VAL" ] && [ -s "$REG_OUT" ]; then
    ERR_VAL=$(tr '\r\n' '  ' < "$REG_OUT" | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//' | cut -c1-240)
  fi
  if [ -z "$ERR_VAL" ] && [ -s "$HTTP_ERR_FILE" ]; then
    ERR_VAL=$(tr '\r\n' '  ' < "$HTTP_ERR_FILE" | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//' | cut -c1-240)
  fi
  echo "REGISTER_FAILED status=$REG_CODE http_tool=$HTTP_TOOL error=${ERR_VAL:-unknown}" >&2
  exit 1
fi

AGENT_ID=$(kv_get "$REG_OUT" "AGENT_ID")
AGENT_TOKEN=$(kv_get "$REG_OUT" "AGENT_TOKEN")
TARGET_NAME=$(kv_get "$REG_OUT" "TARGET_NAME")
IDLE_MIN=$(kv_get "$REG_OUT" "IDLE_MINUTES")
[ -z "$IDLE_MIN" ] && IDLE_MIN="${IDLE:-30}"
case "$IDLE_MIN" in
  ''|*[!0-9]*) IDLE_MIN=30 ;;
esac
if [ "$IDLE_MIN" -le 0 ]; then
  IDLE_SEC=0
  IDLE_LABEL="never"
else
  IDLE_SEC=$((IDLE_MIN * 60))
  [ "$IDLE_SEC" -lt 60 ] && IDLE_SEC=60
  IDLE_LABEL="${IDLE_MIN}m"
fi

REGISTERED=1
echo "REGISTERED target=$TARGET_NAME id=$AGENT_ID runtime=posix-sh idle=$IDLE_LABEL"

LAST_TASK_TS=$(date +%s)
CONSEC_ERR=0
POLL_OUT="${TMP_DIR}/poll_out.txt"
RES_BODY="${TMP_DIR}/res_body.txt"
RES_OUT="${TMP_DIR}/res_out.txt"

while [ "$STOP_REQUESTED" = "0" ]; do
  if [ "$IDLE_SEC" -gt 0 ]; then
    NOW_TS=$(date +%s)
    if [ $((NOW_TS - LAST_TASK_TS)) -ge "$IDLE_SEC" ]; then
      echo "IDLE_TIMEOUT exiting after ${IDLE_SEC}s"
      break
    fi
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
    if [ "$IDLE_SEC" -gt 0 ] && [ "$CONSEC_ERR" -ge 12 ]; then
      echo "TOO_MANY_POLL_ERRORS exiting" >&2
      break
    fi
    if [ "$IDLE_SEC" -le 0 ] && [ "$CONSEC_ERR" -ge 5 ]; then
      sleep 15
    else
      sleep 3
    fi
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
      GREP_B64=$(kv_get "$POLL_OUT" "GREP_B64")
      TAIL_N=$(kv_get "$POLL_OUT" "TAIL_LINES")
      [ -z "$TIMEOUT_S" ] && TIMEOUT_S=30
      [ -z "$MAX_BYTES" ] && MAX_BYTES=32768
      if [ "$HTTP_TOOL" = "wget" ] && [ "$WGET_POST_MODE" = "post-data" ] && [ "$MAX_BYTES" -gt 22500 ]; then
        MAX_BYTES=22500
      fi

      CMD_STR=$(b64_decode_str "$CMD_B64")
      CWD_STR=$(b64_decode_str "$CWD_B64")
      GREP_STR=$(b64_decode_str "$GREP_B64")
      CMD_SCRIPT="${TMP_DIR}/run_cmd.sh"
      printf '%s\n' "$CMD_STR" > "$CMD_SCRIPT"

      if [ -n "$CWD_STR" ] && [ ! -d "$CWD_STR" ]; then
        EXIT_CODE=1
        OK_FLAG=0
        ERR_MSG="cwd does not exist: $CWD_STR"
      else
        if run_cmd_script "$CWD_STR" "$TIMEOUT_S" "$CMD_SCRIPT" "$OUT_FILE" "$ERR_FILE"; then
          EXIT_CODE=0
        else
          EXIT_CODE=$?
        fi
        [ "$EXIT_CODE" -ne 0 ] && OK_FLAG=0
        [ "$EXIT_CODE" -eq 124 ] && ERR_MSG="command timed out after ${TIMEOUT_S}s"
        if [ -n "$GREP_STR" ]; then
          grep -F "$GREP_STR" "$OUT_FILE" > "${OUT_FILE}.g" 2>/dev/null || true
          mv "${OUT_FILE}.g" "$OUT_FILE"
          grep -F "$GREP_STR" "$ERR_FILE" > "${ERR_FILE}.g" 2>/dev/null || true
          mv "${ERR_FILE}.g" "$ERR_FILE"
        fi
        if [ "${TAIL_N:-0}" -gt 0 ]; then
          tail -n "$TAIL_N" "$OUT_FILE" > "${OUT_FILE}.tl" 2>/dev/null || true
          mv "${OUT_FILE}.tl" "$OUT_FILE"
          tail -n "$TAIL_N" "$ERR_FILE" > "${ERR_FILE}.tl" 2>/dev/null || true
          mv "${ERR_FILE}.tl" "$ERR_FILE"
        fi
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
      if [ "$HTTP_TOOL" = "wget" ] && [ "$WGET_POST_MODE" = "post-data" ] && [ "$MAX_BYTES" -gt 45000 ]; then
        MAX_BYTES=45000
      fi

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

    fetch_file)
      FILE_ID=$(kv_get "$POLL_OUT" "FILE_ID")
      DL_TOKEN=$(kv_get "$POLL_OUT" "DOWNLOAD_TOKEN")
      RPATH_B64=$(kv_get "$POLL_OUT" "REMOTE_PATH_B64")
      EXP_SHA=$(kv_get "$POLL_OUT" "SHA256")
      EXP_SIZE=$(kv_get "$POLL_OUT" "SIZE_BYTES")
      CHMOD_VAL=$(kv_get "$POLL_OUT" "CHMOD")
      FETCH_TO=$(kv_get "$POLL_OUT" "TIMEOUT")
      [ -z "$FETCH_TO" ] && FETCH_TO=120
      RPATH=$(b64_decode_str "$RPATH_B64")
      if [ -z "$RPATH" ] || [ -z "$FILE_ID" ] || [ -z "$DL_TOKEN" ]; then
        OK_FLAG=0
        EXIT_CODE=1
        ERR_MSG="remote_path, file_id, and download_token are required"
      else
        RDIR=$(dirname "$RPATH")
        mkdir -p "$RDIR" 2>/dev/null || true
        TMP_DEST="${RDIR}/.$(basename "$RPATH").ops-tmp.$$"
        DL_URL="${HUB}/api/agent/file?id=${AGENT_ID}&file_id=${FILE_ID}&token=${DL_TOKEN}"
        DL_CODE=$(http_req GET "$DL_URL" "$TMP_DEST" "" "$AGENT_TOKEN" "$FETCH_TO")
        if [ "$DL_CODE" != "200" ]; then
          rm -f "$TMP_DEST" 2>/dev/null || true
          OK_FLAG=0
          EXIT_CODE=1
          ERR_MSG="download failed with HTTP ${DL_CODE}"
        else
          # For raw nc/dev-tcp fallback, re-extract exact binary tail if SIZE_BYTES is known
          if [ "$HTTP_TOOL" != "curl" ] && [ "$HTTP_TOOL" != "wget" ] && [ -n "$EXP_SIZE" ] && [ -f "${TMP_DIR}/raw_resp.txt" ]; then
            if [ "$EXP_SIZE" -eq 0 ] 2>/dev/null; then
              : > "$TMP_DEST"
            else
              tail -c "$EXP_SIZE" "${TMP_DIR}/raw_resp.txt" > "$TMP_DEST" 2>/dev/null || true
            fi
          fi
          VERIFY_OK=1
          if [ -n "$EXP_SHA" ]; then
            ACT_SHA=""
            if command -v sha256sum >/dev/null 2>&1; then
              ACT_SHA=$(sha256sum "$TMP_DEST" 2>/dev/null | awk '{print $1}')
            elif command -v shasum >/dev/null 2>&1; then
              ACT_SHA=$(shasum -a 256 "$TMP_DEST" 2>/dev/null | awk '{print $1}')
            fi
            if [ -n "$ACT_SHA" ] && [ "$ACT_SHA" != "$EXP_SHA" ]; then
              VERIFY_OK=0
              ERR_MSG="sha256 mismatch: expected ${EXP_SHA}, got ${ACT_SHA}"
            fi
          fi
          if [ "$VERIFY_OK" = "1" ] && [ -n "$EXP_SIZE" ]; then
            ACT_SIZE=$(wc -c < "$TMP_DEST" 2>/dev/null | tr -d ' ')
            if [ -n "$ACT_SIZE" ] && [ "$ACT_SIZE" != "$EXP_SIZE" ]; then
              VERIFY_OK=0
              ERR_MSG="size mismatch: expected ${EXP_SIZE}, got ${ACT_SIZE}"
            fi
          fi
          if [ "$VERIFY_OK" = "1" ]; then
            [ -n "$CHMOD_VAL" ] && chmod "$CHMOD_VAL" "$TMP_DEST" 2>/dev/null || true
            if mv -f "$TMP_DEST" "$RPATH" 2>/dev/null; then
              printf 'fetched %s (%s bytes)' "$RPATH" "${EXP_SIZE:-0}" > "$OUT_FILE"
            else
              rm -f "$TMP_DEST" 2>/dev/null || true
              OK_FLAG=0
              EXIT_CODE=1
              ERR_MSG="failed to move temp file to $RPATH"
            fi
          else
            rm -f "$TMP_DEST" 2>/dev/null || true
            OK_FLAG=0
            EXIT_CODE=1
          fi
        fi
      fi
      ;;

    push_file)
      GRANT_ID=$(kv_get "$POLL_OUT" "GRANT_ID")
      UP_TOKEN=$(kv_get "$POLL_OUT" "UPLOAD_TOKEN")
      RPATH_B64=$(kv_get "$POLL_OUT" "REMOTE_PATH_B64")
      MAX_BYTES_VAL=$(kv_get "$POLL_OUT" "MAX_BYTES")
      PUSH_TO=$(kv_get "$POLL_OUT" "TIMEOUT")
      [ -z "$PUSH_TO" ] && PUSH_TO=120
      RPATH=$(b64_decode_str "$RPATH_B64")
      if [ -z "$RPATH" ] || [ -z "$GRANT_ID" ] || [ -z "$UP_TOKEN" ]; then
        OK_FLAG=0
        EXIT_CODE=1
        ERR_MSG="remote_path, grant_id, and upload_token are required"
      elif [ ! -f "$RPATH" ]; then
        OK_FLAG=0
        EXIT_CODE=1
        ERR_MSG="file not found: $RPATH"
      else
        FILE_SIZE=$(wc -c < "$RPATH" 2>/dev/null | tr -d ' ')
        [ -z "$FILE_SIZE" ] && FILE_SIZE=0
        if [ -n "$MAX_BYTES_VAL" ] && [ "$MAX_BYTES_VAL" -gt 0 ] 2>/dev/null && [ "$FILE_SIZE" -gt "$MAX_BYTES_VAL" ] 2>/dev/null; then
          OK_FLAG=0
          EXIT_CODE=1
          ERR_MSG="file too large (${FILE_SIZE} bytes, limit ${MAX_BYTES_VAL} bytes)"
        else
          UP_RESP="${TMP_DIR}/push_resp.txt"
          UP_URL="${HUB}/api/agent/upload_file?id=${AGENT_ID}&grant_id=${GRANT_ID}&token=${UP_TOKEN}"
          UP_CODE=$(http_req POST "$UP_URL" "$UP_RESP" "$RPATH" "$AGENT_TOKEN" "$PUSH_TO")
          if [ "$UP_CODE" = "200" ]; then
            printf 'pushed %s (%s bytes)' "$RPATH" "$FILE_SIZE" > "$OUT_FILE"
          else
            OK_FLAG=0
            EXIT_CODE=1
            UP_DETAIL=$(tr '\r\n' ' ' < "$UP_RESP" 2>/dev/null | cut -c1-240)
            if [ -n "$UP_DETAIL" ]; then
              ERR_MSG="upload failed with HTTP ${UP_CODE}: ${UP_DETAIL}"
            else
              ERR_MSG="upload failed with HTTP ${UP_CODE}"
            fi
          fi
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
