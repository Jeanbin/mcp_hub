#!/usr/bin/env python3
"""Ops MCP Hub: Zero-dependency HTTP/MCP hub for ephemeral TKE containers and Linux servers."""

from __future__ import annotations

import argparse
import ast
import base64
from collections import deque
import gzip
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import py_compile
import queue
import re
import secrets
import shlex
import shutil
import signal
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any, Callable
import urllib.error
from urllib.parse import parse_qs, quote, urlparse
import urllib.request
import zipfile


PROTOCOL_VERSION_STREAMABLE = "2025-03-26"
PROTOCOL_VERSION_SSE = "2024-11-05"
SERVER_NAME = "ops-mcp-hub"
SERVER_VERSION = "0.2.18"

DEFAULT_GITHUB_REPO = "Jeanbin/mcp_hub"
GITHUB_API_BASE = "https://api.github.com"
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
MAX_RELEASE_ARCHIVE_BYTES = 50 * 1024 * 1024
STREAM_CHUNK_SIZE = 65536
STAGED_FILE_TTL_SECONDS = 600
MAX_STAGED_FILE_BYTES = max(1, int(os.environ.get("OPS_HUB_MAX_UPLOAD_MB", "512") or "512")) * 1024 * 1024
MAX_PROFILE_DATA_BYTES = 128 * 1024
MAX_PROFILES_COUNT = 1000
MAX_PROFILE_DEPTH = 16
MAX_TARGET_LOGS_PER_HOST = 200
MAX_TARGET_LOG_HOSTS = 500
MAX_AUDIT_TEXT_CHARS = 16384
MAX_INLINE_GUARD_PROFILE_BYTES = 4096
GZIP_MIN_BYTES = 1024
ADMIN_PASSWORD_MIN_LEN = 6
ADMIN_PASSWORD_MAX_LEN = 128
ADMIN_PASSWORD_PBKDF2_ITERS = 200_000
ADMIN_SESSION_TTL_SECONDS = 7 * 24 * 3600
ADMIN_SESSION_MAX_COUNT = 64
ADMIN_SESSION_PREFIX = "adm_"
LOGIN_MAX_FAILURES = 10
LOGIN_LOCKOUT_SECONDS = 60
PERSISTED_AGENT_MAX_OFFLINE_SECONDS = 30 * 24 * 3600
PERSISTED_AGENT_SEEN_SAVE_INTERVAL = 3600
MAX_PERSISTED_AGENTS = 500
STATIC_JOIN_KEY_MARKER = "__static_join_key__"

UPDATE_FILES = [
    "hub.py",
    "mcp_stdio_bridge.py",
    "web/index.html",
    "agents/join.sh",
    "agents/join.ps1",
    "agents/agent.py",
    "agents/agent.mjs",
    "agents/agent.sh",
    "agents/agent.ps1",
    "deploy/install.sh",
    "deploy/deploy_server.sh",
    "deploy/setup_tls.sh",
    "deploy/setup_cf_tunnel.sh",
    "deploy/update_server.sh",
    "deploy/Caddyfile.example",
    "deploy/nginx.conf.example",
    "deploy/Dockerfile",
    "deploy/docker-compose.cf-tunnel.yml",
]
EXECUTABLE_FILES = {
    "hub.py",
    "mcp_stdio_bridge.py",
    "agents/join.sh",
    "agents/agent.py",
    "agents/agent.mjs",
    "agents/agent.sh",
    "deploy/install.sh",
    "deploy/deploy_server.sh",
    "deploy/setup_tls.sh",
    "deploy/setup_cf_tunnel.sh",
    "deploy/update_server.sh",
}
UPDATE_MANAGED_DIRS = ("agents", "web", "deploy")

BASE_DIR = Path(__file__).resolve().parent
AGENTS_DIR = BASE_DIR / "agents"
WEB_DIR = BASE_DIR / "web"
ALLOWED_DOWNLOADS = {
    "agent.py": "text/x-python; charset=utf-8",
    "agent.mjs": "application/javascript; charset=utf-8",
    "agent.sh": "text/x-shellscript; charset=utf-8",
    "agent.ps1": "text/plain; charset=utf-8",
}

K8S_DEPLOY_RE = re.compile(r"^(.+)-(?:[a-f0-9]{7,10}|[a-z0-9]{8,10})-[a-z0-9]{5}$")
SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")

DANGEROUS_CMD_PATTERNS = [
    (re.compile(r"(?:^|\s|;|&&|\|\|)rm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)\s+/(?:\s|$|\*)"), "refusing destructive 'rm -rf /' command"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)mkfs(?:\.[a-z0-9]+)?\s+"), "refusing filesystem format command (mkfs)"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)dd\s+if="), "refusing raw disk/stream overwrite command (dd if=)"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:"), "refusing fork bomb pattern"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)(?:shutdown(?:\.exe)?|reboot|halt|poweroff|stop-computer|restart-computer)(?:\s|$)", re.IGNORECASE), "refusing host power/reboot command"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)init\s+[06](?:\s|$)"), "refusing init 0/6 command"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)(?:format(?:\.com)?\s+[a-z]:|format-volume\b)", re.IGNORECASE), "refusing Windows drive/volume format command"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)(?:rd|rmdir)\s+(?:[^;&|\n]*\/s\b[^;&|\n]*[a-z]:\\+(?:\s|$|\"|'|\*)|[^;&|\n]*[a-z]:\\+(?:\s|\"|'|\*)[^;&|\n]*\/s(?:\s|$))", re.IGNORECASE), "refusing recursive drive root removal (rd/rmdir)"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)del\s+(?:[^;&|\n]*\/s\b[^;&|\n]*[a-z]:\\+(?:\s|$|\"|'|\*)|[^;&|\n]*[a-z]:\\+(?:\s|\"|'|\*)[^;&|\n]*\/s(?:\s|$))", re.IGNORECASE), "refusing recursive drive root deletion (del)"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)(?:remove-item|ri|rm)\s+(?:[^;&|\n]*-r(?:ecurse)?\b[^;&|\n]*[a-z]:\\+(?:\s|$|\"|'|\*)|[^;&|\n]*[a-z]:\\+(?:\s|\"|'|\*)[^;&|\n]*-r(?:ecurse)?\b)", re.IGNORECASE), "refusing recursive drive root removal (Remove-Item)"),
    (re.compile(r"(?:^|\s|;|&&|\|\|)(?:diskpart|bcdedit|clear-disk)(?:\.exe)?(?:\s|$)", re.IGNORECASE), "refusing disk/boot modification command"),
]


def normalize_target_name(hostname: str, explicit_name: str = "") -> str:
    """Normalize explicit name or K8s Pod hostname into a stable logical target name."""
    raw = (explicit_name or "").strip()
    if raw:
        cleaned = SAFE_NAME_RE.sub("-", raw).strip("-.")
        return cleaned or "target"

    host = (hostname or "").strip()
    if not host:
        return "target"

    m = K8S_DEPLOY_RE.match(host)
    if m:
        base = m.group(1)
        cleaned = SAFE_NAME_RE.sub("-", base).strip("-.")
        return cleaned or host

    cleaned = SAFE_NAME_RE.sub("-", host).strip("-.")
    return cleaned or "target"


_GENERIC_HOSTNAMES = frozenset({"", "unknown", "localhost", "localhost.localdomain"})


def compute_profile_key(hostname: str, fallback_name: str = "") -> str:
    """Compute a stable host-level key across reconnects and K8s Pod restarts."""
    host = (hostname or "").strip()
    if host and host.lower() not in _GENERIC_HOSTNAMES:
        return normalize_target_name(host, "")
    fb = (fallback_name or "").strip()
    if fb:
        return normalize_target_name("", fb)
    return "target"


def _validate_profile_data(data: Any, depth: int = 0) -> str | None:
    if depth > MAX_PROFILE_DEPTH:
        return f"profile data exceeds maximum nesting depth ({MAX_PROFILE_DEPTH})"
    if data is None or isinstance(data, (bool, int, float, str)):
        return None
    if isinstance(data, list):
        for item in data:
            err = _validate_profile_data(item, depth + 1)
            if err:
                return err
        return None
    if isinstance(data, dict):
        for k, v in data.items():
            if not isinstance(k, str) or not k.strip():
                return "profile object keys must be non-empty strings"
            err = _validate_profile_data(v, depth + 1)
            if err:
                return err
        return None
    return f"unsupported value type in profile data: {type(data).__name__}"


def _deep_merge_profile_dict(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge patch into base. Keys mapped to None are removed."""
    result = dict(base)
    for k, v in patch.items():
        if v is None:
            result.pop(k, None)
        elif isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _deep_merge_profile_dict(result[k], v)
        else:
            result[k] = v
    return result


def _strip_none_profile_values(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_none_profile_values(v) for k, v in obj.items() if v is not None}
    if isinstance(obj, list):
        return [_strip_none_profile_values(v) for v in obj]
    return obj


def _delete_profile_key_path(data: dict[str, Any], key_path: str) -> bool:
    """Delete an exact top-level key or dot-separated nested key path."""
    kp = (key_path or "").strip()
    if not kp:
        return False
    if kp in data:
        del data[kp]
        return True
    parts = [p for p in kp.split(".") if p]
    if len(parts) < 2:
        return False
    cur: Any = data
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur:
            return False
        cur = cur[p]
    if isinstance(cur, dict) and parts[-1] in cur:
        del cur[parts[-1]]
        return True
    return False


def _summarize_profile_data(data: dict[str, Any], max_chars: int = 240) -> str:
    """Generate a compact human/LLM-readable preview of arbitrary profile JSON."""
    if not isinstance(data, dict) or not data:
        return ""
    parts: list[str] = []
    priority_keys = ("summary", "panel", "deploy_mode", "managed_by", "warnings", "注意事项", "notes")
    seen: set[str] = set()
    for k in priority_keys:
        if k in data and data[k] not in (None, "", [], {}):
            seen.add(k)
            val = data[k]
            if isinstance(val, str):
                text = val.strip().replace("\n", " ")
            elif isinstance(val, list):
                text = "; ".join(str(x).strip().replace("\n", " ") for x in val[:3] if x not in (None, ""))
            elif isinstance(val, dict):
                text = ", ".join(list(val.keys())[:5])
            else:
                text = str(val)
            if text:
                parts.append(f"{k}={text[:90]}")
    other_keys = [k for k in data.keys() if k not in seen]
    if other_keys:
        shown = ", ".join(other_keys[:8])
        if len(other_keys) > 8:
            shown += f" (+{len(other_keys) - 8})"
        parts.append(f"keys=[{shown}]")
    summary = " | ".join(parts)
    if len(summary) > max_chars:
        summary = summary[: max_chars - 3] + "..."
    return summary


def _truncate_audit_text(text: Any, max_chars: int = MAX_AUDIT_TEXT_CHARS) -> str:
    if text is None:
        return ""
    s = str(text)
    if len(s) <= max_chars:
        return s
    omitted = len(s) - max_chars
    return f"{s[:max_chars]}\n... (truncated {omitted} chars)"


def _hash_admin_password(password: str, iterations: int = ADMIN_PASSWORD_PBKDF2_ITERS) -> dict[str, Any]:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {
        "algo": "pbkdf2_sha256",
        "iterations": int(iterations),
        "salt": salt.hex(),
        "hash": dk.hex(),
        "updated_at": time.time(),
    }


def _verify_admin_password_record(password: str, record: dict[str, Any] | None) -> bool:
    if not password or not isinstance(record, dict):
        return False
    if record.get("algo") != "pbkdf2_sha256":
        return False
    try:
        iterations = int(record.get("iterations") or 0)
        salt = bytes.fromhex(str(record.get("salt") or ""))
        expected = bytes.fromhex(str(record.get("hash") or ""))
    except (TypeError, ValueError):
        return False
    if iterations < 10_000 or not salt or not expected:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def _hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def validate_command(cmd: str) -> str | None:
    """Return an error reason if command matches high-risk denylist patterns."""
    if not cmd or not cmd.strip():
        return "command must not be empty"
    for pattern, reason in DANGEROUS_CMD_PATTERNS:
        if pattern.search(cmd):
            return reason
    return None


READONLY_SAFE_ENV_VARS = frozenset({
    "LANG", "LC_ALL", "LC_CTYPE", "TZ", "COLUMNS", "LINES", "NO_COLOR",
})

READONLY_ALLOWED_BIN_PREFIXES = (
    "/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/",
)

READONLY_SIMPLE_COMMANDS = frozenset({
    "echo", "printf", "true", "false", "test", "[", "pwd", "id", "whoami",
    "hostname", "uname", "uptime", "date", "cal", "nproc", "arch", "groups",
    "printenv", "ls", "ll", "dir", "stat", "file", "readlink", "realpath",
    "basename", "dirname", "tree", "which", "whereis", "cat", "tac", "nl",
    "head", "tail", "wc", "cut", "tr", "uniq", "comm", "diff", "cmp", "paste",
    "column", "fold", "fmt", "strings", "hexdump", "od", "xxd", "md5sum",
    "sha1sum", "sha256sum", "cksum", "grep", "egrep", "fgrep", "zgrep", "zcat",
    "zless", "bzcat", "xzcat", "ps", "pgrep", "pidof", "top", "free", "df",
    "du", "vmstat", "iostat", "mpstat", "sar", "lscpu", "lsblk", "lsmod",
    "lspci", "lsusb", "lsof", "ss", "netstat", "arp", "route", "ping", "ping6",
    "traceroute", "tracepath", "dig", "nslookup", "host", "getent", "last",
    "who", "w", "locale", "jps", "jstat", "jstack", "jinfo",
})

_SAFE_REDIR_PATTERNS = (
    "2>/dev/null",
    "2> /dev/null",
    "2>&1",
    "1>&2",
)
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def _split_readonly_segments(cmd: str) -> tuple[list[str] | None, str | None]:
    """Scan shell command with quote awareness, forbid unsafe syntax, and split pipeline/chain segments."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    need_nonempty_next = False
    n = len(cmd)
    i = 0

    def _flush_segment(from_nl: bool) -> str | None:
        nonlocal need_nonempty_next
        seg = "".join(buf).strip()
        buf.clear()
        if not seg:
            if need_nonempty_next and not from_nl:
                return "empty command segment around operator"
            return None
        need_nonempty_next = False
        segments.append(seg)
        return None

    while i < n:
        ch = cmd[i]

        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue

        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue

        if ch == "\\":
            buf.append(ch)
            escaped = True
            i += 1
            continue

        if in_double:
            if ch == "`":
                return None, "command substitution (`...`) is not allowed in readonly mode"
            if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                return None, "command substitution ($(...)) is not allowed in readonly mode"
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue

        # Outside quotes
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue

        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if ch == "`":
            return None, "command substitution (`...`) is not allowed in readonly mode"

        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            return None, "command substitution ($(...)) is not allowed in readonly mode"

        if ch in ("<", ">") and i + 1 < n and cmd[i + 1] == "(":
            return None, "process substitution is not allowed in readonly mode"

        if ch in ("(", ")", "{", "}"):
            return None, f"subshell or grouping '{ch}' is not allowed in readonly mode"

        if ch == "<" and i + 1 < n and cmd[i + 1] == "<":
            return None, "heredoc (<<) is not allowed in readonly mode"

        # Allow exact safe stderr/stdout redirections: 2>/dev/null, 2> /dev/null, 2>&1, 1>&2
        if ch in ("1", "2") and (i == 0 or cmd[i - 1].isspace() or cmd[i - 1] in (";", "|", "&")):
            matched_safe = None
            for pat in _SAFE_REDIR_PATTERNS:
                if cmd.startswith(pat, i):
                    end_idx = i + len(pat)
                    if end_idx == n or cmd[end_idx].isspace() or cmd[end_idx] in (";", "|", "&", "\n", "\r"):
                        matched_safe = pat
                        break
            if matched_safe is not None:
                buf.append(" ")
                i += len(matched_safe)
                continue

        if ch == ">":
            return None, "output redirection ('>') is not allowed in readonly mode"

        if ch == "&":
            if i + 1 < n and cmd[i + 1] == "&":
                err = _flush_segment(from_nl=False)
                if err:
                    return None, err
                if not segments:
                    return None, "empty command segment before '&&'"
                need_nonempty_next = True
                i += 2
                continue
            return None, "background/redirection operator ('&') is not allowed in readonly mode"

        if ch == "|":
            op_len = 2 if (i + 1 < n and cmd[i + 1] == "|") else 1
            op_str = "||" if op_len == 2 else "|"
            err = _flush_segment(from_nl=False)
            if err:
                return None, err
            if not segments:
                return None, f"empty command segment before '{op_str}'"
            need_nonempty_next = True
            i += op_len
            continue

        if ch == ";":
            err = _flush_segment(from_nl=False)
            if err:
                return None, err
            if not segments:
                return None, "empty command segment before ';'"
            need_nonempty_next = True
            i += 1
            continue

        if ch in ("\n", "\r"):
            err = _flush_segment(from_nl=True)
            if err:
                return None, err
            i += 1
            continue

        buf.append(ch)
        i += 1

    if in_single or in_double or escaped:
        return None, "unclosed quote or trailing escape in readonly mode"

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    elif need_nonempty_next:
        return None, "trailing operator without following command"

    if not segments:
        return None, "command must not be empty"
    return segments, None


def _has_short_flag(args: list[str], flag_chars: set[str]) -> str | None:
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            for ch in arg[1:]:
                if ch in flag_chars:
                    return f"-{ch}"
    return None


def _validate_sed_args(args: list[str]) -> str | None:
    bad_short = _has_short_flag(args, {"i", "f"})
    if bad_short:
        return f"sed option '{bad_short}' is not allowed in readonly mode"
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("--in-place") or arg.startswith("--file"):
            return f"sed option '{arg}' is not allowed in readonly mode"

    # Extract script expressions (-e <expr> or first non-option arg) and block 'e'/'w'/'W' commands
    scripts: list[str] = []
    i = 0
    saw_e_flag = False
    while i < len(args):
        a = args[i]
        if a == "--":
            if not saw_e_flag and i + 1 < len(args):
                scripts.append(args[i + 1])
            break
        if a in ("-e", "--expression"):
            saw_e_flag = True
            if i + 1 < len(args):
                scripts.append(args[i + 1])
                i += 2
                continue
        elif a.startswith("--expression="):
            saw_e_flag = True
            scripts.append(a.split("=", 1)[1])
        elif a.startswith("-e") and len(a) > 2:
            saw_e_flag = True
            scripts.append(a[2:])
        elif not a.startswith("-") and not saw_e_flag and not scripts:
            scripts.append(a)
        i += 1

    for sc in scripts:
        if re.search(r"(?:^|[;\s])(?:[0-9,$]*\s*)?[wWe](?:\s|$|/)", sc):
            return "sed write/execute command ('w'/'W'/'e') is not allowed in readonly mode"
    return None


def _validate_awk_args(args: list[str]) -> str | None:
    bad_short = _has_short_flag(args, {"i", "f", "l"})
    if bad_short:
        return f"awk option '{bad_short}' is not allowed in readonly mode"
    program = ""
    skip_next = False
    for a in args:
        if skip_next:
            skip_next = False
            continue
        if a == "--":
            continue
        if a.startswith(("--include", "--file", "--load")):
            return f"awk option '{a}' is not allowed in readonly mode"
        if a in ("-F", "-v", "--field-separator", "--assign"):
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        if not program:
            program = a
            break

    if program:
        if re.search(r"\bsystem\s*\(", program):
            return "awk system() is not allowed in readonly mode"
        if re.search(r"\bgetline\b", program):
            return "awk getline is not allowed in readonly mode"
        if re.search(r"\bclose\s*\(", program):
            return "awk close() is not allowed in readonly mode"
        if ">>" in program or "|&" in program:
            return "awk redirection/coprocess is not allowed in readonly mode"
        if re.search(r"\bprintf?\b[^;{}\n]*>", program):
            return "awk output redirection ('>') is not allowed in readonly mode"
    return None


def _validate_curl_args(args: list[str]) -> str | None:
    forbidden_exact = {
        "-o", "-O", "-d", "-F", "-T", "-K", "-c", "-D",
        "--output", "--remote-name", "--remote-name-all", "--data", "--data-ascii",
        "--data-binary", "--data-raw", "--data-urlencode", "--json", "--form",
        "--form-string", "--upload-file", "--config", "--cookie-jar", "--dump-header",
        "--trace", "--trace-ascii", "--next", "--create-dirs", "--output-dir",
    }
    forbidden_short = {"o", "O", "d", "F", "T", "K", "c", "D"}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a in forbidden_exact or any(
            a.startswith(p) for p in (
                "--output=", "--data=", "--data-", "--json=", "--form=",
                "--upload-file=", "--config=", "--cookie-jar=", "--dump-header=",
                "--trace=", "--trace-ascii=", "--output-dir=",
            )
        ):
            return f"curl option '{a}' is not allowed in readonly mode"
        if a in ("-X", "--request"):
            if i + 1 >= len(args):
                return "curl -X requires a method"
            method = args[i + 1].upper()
            if method not in ("GET", "HEAD"):
                return f"curl HTTP method '{method}' is not allowed in readonly mode"
            i += 2
            continue
        if a.startswith("--request="):
            method = a.split("=", 1)[1].upper()
            if method not in ("GET", "HEAD"):
                return f"curl HTTP method '{method}' is not allowed in readonly mode"
        elif a.startswith("-X") and len(a) > 2:
            method = a[2:].upper()
            if method not in ("GET", "HEAD"):
                return f"curl HTTP method '{method}' is not allowed in readonly mode"
        elif a.startswith("-") and not a.startswith("--") and len(a) > 1:
            for ch in a[1:]:
                if ch in forbidden_short:
                    return f"curl option '-{ch}' is not allowed in readonly mode"
                if ch == "X":
                    if i + 1 >= len(args) or args[i + 1].upper() not in ("GET", "HEAD"):
                        return "curl non-GET/HEAD method is not allowed in readonly mode"
        i += 1
    return None


def _validate_readonly_segment(seg: str) -> str | None:
    try:
        tokens = shlex.split(seg, posix=True)
    except ValueError as exc:
        return f"invalid shell syntax in readonly mode: {exc}"

    if not tokens:
        return "empty command segment"

    idx = 0
    while idx < len(tokens):
        m = _ENV_ASSIGN_RE.match(tokens[idx])
        if not m:
            break
        var_name = m.group(1)
        if var_name not in READONLY_SAFE_ENV_VARS:
            return f"environment assignment '{var_name}=' is not allowed in readonly mode"
        idx += 1

    if idx >= len(tokens):
        return "bare environment assignment without command is not allowed in readonly mode"

    cmd_tok = tokens[idx]
    args = tokens[idx + 1:]

    if "/" in cmd_tok or "\\" in cmd_tok:
        if ".." in cmd_tok or not cmd_tok.startswith(READONLY_ALLOWED_BIN_PREFIXES):
            return f"command path '{cmd_tok}' is not allowed in readonly mode"
        base = cmd_tok.rsplit("/", 1)[-1]
    else:
        base = cmd_tok

    if base in READONLY_SIMPLE_COMMANDS:
        return None

    if base == "env":
        if any(a not in ("-0", "--null") for a in args):
            return "env with command or arguments is not allowed in readonly mode"
        return None

    if base == "command":
        if not args or any(a not in ("-v", "-V") and a.startswith("-") for a in args):
            return "command builtin is restricted to -v/-V in readonly mode"
        if "-v" not in args and "-V" not in args:
            return "command builtin requires -v or -V in readonly mode"
        return None

    if base == "java":
        if args not in (["-version"], ["--version"]):
            return "java is restricted to -version in readonly mode"
        return None

    if base == "sort":
        if _has_short_flag(args, {"o"}) or any(a == "--output" or a.startswith("--output=") for a in args):
            return "sort -o/--output is not allowed in readonly mode"
        return None

    if base == "dmesg":
        if _has_short_flag(args, {"c", "C", "D", "E", "n"}) or any(
            a in ("--clear", "--read-clear", "--console-off", "--console-on", "--console-level")
            or a.startswith("--console-level=")
            for a in args
        ):
            return "dmesg mutating option is not allowed in readonly mode"
        return None

    if base == "sed":
        return _validate_sed_args(args)

    if base in ("awk", "gawk", "mawk"):
        return _validate_awk_args(args)

    if base == "find":
        forbidden_find = {
            "-delete", "-exec", "-execdir", "-ok", "-okdir",
            "-fprint", "-fprint0", "-fprintf", "-fls",
        }
        for a in args:
            if a in forbidden_find:
                return f"find option '{a}' is not allowed in readonly mode"
        return None

    if base == "ip":
        allowed_objs = {"addr", "a", "address", "route", "r", "link", "l", "neigh", "n", "rule"}
        forbidden_verbs = {"add", "del", "delete", "set", "change", "replace", "flush", "up", "down"}
        pos = [a for a in args if not a.startswith("-")]
        if not pos or pos[0] not in allowed_objs:
            return "ip is restricted to addr/route/link/neigh/rule in readonly mode"
        if any(p in forbidden_verbs for p in pos[1:]):
            return "ip mutating action is not allowed in readonly mode"
        return None

    if base == "ifconfig":
        if len(args) > 1 or any(a in ("up", "down", "add", "del", "netmask", "mtu") for a in args):
            return "ifconfig mutating action is not allowed in readonly mode"
        return None

    if base == "curl":
        return _validate_curl_args(args)

    if base == "wget":
        forbidden_wget = ("--post-data", "--post-file", "--body-data", "--body-file", "--method")
        for a in args:
            if any(a == p or a.startswith(p + "=") for p in forbidden_wget):
                return f"wget option '{a}' is not allowed in readonly mode"
        has_spider = "--spider" in args
        has_stdout = "-O-" in args or any(
            i + 1 < len(args) and args[i] == "-O" and args[i + 1] == "-"
            for i in range(len(args))
        )
        if not (has_spider or has_stdout):
            return "wget in readonly mode requires --spider or -O -"
        return None

    if base in ("nc", "ncat"):
        if _has_short_flag(args, {"e", "c", "l"}) or "-z" not in args:
            return f"{base} in readonly mode only allows port check (-z)"
        return None

    if base == "jcmd":
        if not args or args == ["-l"]:
            return None
        allowed_jcmd = {
            "VM.version", "VM.flags", "VM.command_line", "VM.system_properties",
            "VM.uptime", "VM.info", "VM.native_memory", "GC.heap_info",
            "GC.class_histogram", "Thread.print", "PerfCounter.print", "help",
        }
        if len(args) == 2 and args[1] in allowed_jcmd:
            return None
        return "jcmd is restricted to read-only diagnostic subcommands in readonly mode"

    if base == "jmap":
        allowed_jmap = {"-heap", "-histo", "-histo:live", "-clstats", "-finalizerinfo"}
        if any(a.startswith("-dump") for a in args):
            return "jmap -dump is not allowed in readonly mode"
        if not any(a in allowed_jmap for a in args):
            return "jmap is restricted to -heap/-histo/-clstats/-finalizerinfo in readonly mode"
        return None

    if base in ("docker", "crictl"):
        allowed_ctr = {"ps", "logs", "inspect", "stats", "top", "images", "version", "info"}
        pos = [a for a in args if not a.startswith("-")]
        if not pos or pos[0] not in allowed_ctr:
            return f"{base} is restricted to read-only subcommands in readonly mode"
        return None

    if base == "kubectl":
        allowed_kube = {"get", "describe", "logs", "top", "version", "cluster-info"}
        pos = [a for a in args if not a.startswith("-")]
        if not pos or pos[0] not in allowed_kube:
            return "kubectl is restricted to get/describe/logs/top/version/cluster-info in readonly mode"
        return None

    if base == "systemctl":
        allowed_sys = {"status", "is-active", "is-enabled", "list-units", "list-timers", "cat", "show"}
        pos = [a for a in args if not a.startswith("-")]
        if not pos or pos[0] not in allowed_sys:
            return "systemctl is restricted to read-only query subcommands in readonly mode"
        return None

    if base == "journalctl":
        forbidden_j = ("--vacuum", "--rotate", "--flush", "--relinquish-var", "--sync")
        if any(a.startswith(forbidden_j) for a in args):
            return "journalctl mutating option is not allowed in readonly mode"
        return None

    if base == "timedatectl":
        if not args or args[0] in ("status", "show"):
            return None
        return "timedatectl is restricted to status/show in readonly mode"

    if base == "ulimit":
        if any(not a.startswith("-") for a in args):
            return "ulimit modification is not allowed in readonly mode"
        return None

    return f"command '{base}' is not allowed in readonly mode"


def is_windows_os(os_info: str) -> bool:
    """Return True if an agent's reported OS string represents Windows."""
    s = (os_info or "").strip().lower()
    return s.startswith("windows")


WINDOWS_READONLY_ALLOWED_BIN_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "%systemroot%\\system32\\",
    "$env:systemroot\\system32\\",
)

WINDOWS_READONLY_SIMPLE_COMMANDS = frozenset({
    # PowerShell read-only cmdlets & safe aliases (never include sc=Set-Content, set=Set-Variable, etc.)
    "echo", "write-output", "write-host", "pwd", "get-location", "gl",
    "ls", "dir", "gci", "get-childitem",
    "cat", "gc", "type", "get-content",
    "ps", "gps", "get-process",
    "get-service", "gsv",
    "get-item", "gi", "get-itemproperty", "gp", "get-itempropertyvalue", "gpv",
    "test-path", "select-string", "sls",
    "select-object", "select", "sort-object",
    "where-object", "where", "?",
    "measure-object", "measure", "group-object", "group",
    "format-table", "ft", "format-list", "fl", "format-wide", "fw", "out-string",
    "get-date", "get-host", "get-culture", "get-timezone", "get-uptime",
    "get-computerinfo", "get-ciminstance", "gcim", "get-wmiobject", "gwmi",
    "get-volume", "get-disk", "get-partition", "get-psdrive", "gdr",
    "get-nettcpconnection", "get-netudpendpoint", "get-netipaddress",
    "get-netipconfiguration", "get-netadapter", "get-netroute",
    "get-dnsclientserveraddress", "get-netfirewallrule", "get-netfirewallprofile",
    "test-netconnection", "tnc", "resolve-dnsname",
    "get-eventlog", "get-winevent",
    "get-scheduledtask", "get-scheduledtaskinfo",
    "get-hotfix", "get-localuser", "get-localgroup", "get-localgroupmember",
    "get-acl", "get-filehash", "get-command", "gcm", "get-module", "gmo",
    "get-executionpolicy", "get-counter", "get-variable", "gv",
    "compare-object", "diff", "convertto-json", "convertto-csv",
    # Native Windows diagnostic tools
    "hostname", "whoami", "ver", "systeminfo", "tasklist", "netstat",
    "ping", "tracert", "pathping", "nslookup", "findstr", "tree",
    "quser", "qwinsta", "query", "driverquery", "fltmc", "chcp",
    "getmac", "klist", "gpresult",
    "jps", "jstat", "jstack", "jinfo",
})

_WIN_SAFE_REDIR_PATTERNS = (
    "2>$null",
    "2> $null",
    "2>nul",
    "2> nul",
    "2>&1",
    "1>&2",
)


def _split_windows_readonly_segments(cmd: str) -> tuple[list[str] | None, str | None]:
    """Scan PowerShell command with quote awareness, forbid unsafe syntax, and split pipeline/chain segments."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    need_nonempty_next = False
    n = len(cmd)
    i = 0
    cmd_low = cmd.lower()

    def _flush_segment(from_nl: bool) -> str | None:
        nonlocal need_nonempty_next
        seg = "".join(buf).strip()
        buf.clear()
        if not seg:
            if need_nonempty_next and not from_nl:
                return "empty command segment around operator"
            return None
        need_nonempty_next = False
        segments.append(seg)
        return None

    while i < n:
        ch = cmd[i]

        if in_single:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and cmd[i + 1] == "'":
                    buf.append(cmd[i + 1])
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if in_double:
            if ch == "`":
                return None, "backtick escape (`) is not allowed in readonly mode"
            if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                return None, "command substitution ($(...)) is not allowed in readonly mode"
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue

        # Outside quotes
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue

        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if ch == "`":
            return None, "backtick escape (`) is not allowed in readonly mode"

        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            return None, "command substitution ($(...)) is not allowed in readonly mode"

        if ch in ("(", ")", "{", "}"):
            return None, f"subexpression or script block '{ch}' is not allowed in readonly mode"

        if ch == ":" and i + 1 < n and cmd[i + 1] == ":":
            return None, "static .NET method invocation ('::') is not allowed in readonly mode"

        # Allow exact safe stderr/stdout redirections: 2>$null, 2>nul, 2>&1, 1>&2
        if ch in ("1", "2") and (i == 0 or cmd[i - 1].isspace() or cmd[i - 1] in (";", "|", "&")):
            matched_safe = None
            for pat in _WIN_SAFE_REDIR_PATTERNS:
                if cmd_low.startswith(pat, i):
                    end_idx = i + len(pat)
                    if end_idx == n or cmd[end_idx].isspace() or cmd[end_idx] in (";", "|", "&", "\n", "\r"):
                        matched_safe = pat
                        break
            if matched_safe is not None:
                buf.append(" ")
                i += len(matched_safe)
                continue

        if ch in (">", "<"):
            return None, f"I/O redirection ('{ch}') is not allowed in readonly mode"

        if ch == "&":
            if i + 1 < n and cmd[i + 1] == "&":
                err = _flush_segment(from_nl=False)
                if err:
                    return None, err
                if not segments:
                    return None, "empty command segment before '&&'"
                need_nonempty_next = True
                i += 2
                continue
            return None, "call/background operator ('&') is not allowed in readonly mode"

        if ch == "|":
            op_len = 2 if (i + 1 < n and cmd[i + 1] == "|") else 1
            op_str = "||" if op_len == 2 else "|"
            err = _flush_segment(from_nl=False)
            if err:
                return None, err
            if not segments:
                return None, f"empty command segment before '{op_str}'"
            need_nonempty_next = True
            i += op_len
            continue

        if ch == ";":
            err = _flush_segment(from_nl=False)
            if err:
                return None, err
            if not segments:
                return None, "empty command segment before ';'"
            need_nonempty_next = True
            i += 1
            continue

        if ch in ("\n", "\r"):
            err = _flush_segment(from_nl=True)
            if err:
                return None, err
            i += 1
            continue

        buf.append(ch)
        i += 1

    if in_single or in_double:
        return None, "unclosed quote in readonly mode"

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    elif need_nonempty_next:
        return None, "trailing operator without following command"

    if not segments:
        return None, "command must not be empty"
    return segments, None


def _tokenize_windows_segment(seg: str) -> tuple[list[str] | None, str | None]:
    """Tokenize a PowerShell command segment without POSIX backslash stripping."""
    tokens: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    has_token = False
    i = 0
    n = len(seg)

    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and seg[i + 1] == "'":
                    cur.append("'")
                    i += 2
                    continue
                in_single = False
            else:
                cur.append(ch)
            i += 1
            continue

        if in_double:
            if ch == '"':
                in_double = False
            else:
                cur.append(ch)
            i += 1
            continue

        if ch.isspace():
            if has_token:
                tokens.append("".join(cur))
                cur.clear()
                has_token = False
            i += 1
            continue

        if ch == "'":
            in_single = True
            has_token = True
            i += 1
            continue

        if ch == '"':
            in_double = True
            has_token = True
            i += 1
            continue

        cur.append(ch)
        has_token = True
        i += 1

    if in_single or in_double:
        return None, "unclosed quote in readonly mode"
    if has_token:
        tokens.append("".join(cur))
    return tokens, None


def _validate_windows_readonly_segment(seg: str) -> str | None:
    tokens, tok_err = _tokenize_windows_segment(seg)
    if tok_err or not tokens:
        return tok_err or "empty command segment"

    cmd_tok = tokens[0]
    args = tokens[1:]

    if cmd_tok == ".":
        return "dot-sourcing ('.') is not allowed in readonly mode"
    if cmd_tok.startswith("$"):
        return "variable assignment or expression is not allowed in readonly mode"
    if args and args[0] in ("=", "+=", "-=", "*=", "/="):
        return "assignment expression is not allowed in readonly mode"

    if "/" in cmd_tok or "\\" in cmd_tok:
        norm = cmd_tok.replace("/", "\\").lower()
        if ".." in norm or not norm.startswith(WINDOWS_READONLY_ALLOWED_BIN_PREFIXES):
            return f"command path '{cmd_tok}' is not allowed in readonly mode"
        base_raw = norm.rsplit("\\", 1)[-1]
    else:
        base_raw = cmd_tok.lower()

    # Bare 'sc' in Windows PowerShell is an alias for Set-Content (file write)!
    if base_raw == "sc":
        return "bare 'sc' (PowerShell Set-Content alias) is not allowed in readonly mode; use 'sc.exe query' or 'Get-Service'"

    if base_raw == "sc.exe":
        allowed_sc = {
            "query", "queryex", "qc", "qdescription", "qfailure",
            "qsidtype", "qprivs", "sdshow", "getdisplayname", "getkeyname", "enumdepend",
        }
        if not args or args[0].lower() not in allowed_sc:
            return "sc.exe is restricted to read-only query subcommands in readonly mode"
        return None

    base = base_raw[:-4] if base_raw.endswith(".exe") else base_raw

    if base in WINDOWS_READONLY_SIMPLE_COMMANDS:
        return None

    if base == "sort":
        if any(a.lower() in ("-o", "/o", "/output") or a.lower().startswith(("/o:", "/output:")) for a in args):
            return "sort output file option is not allowed in readonly mode"
        return None

    if base == "ipconfig":
        forbidden_ipcfg = {
            "/release", "/release6", "/renew", "/renew6", "/flushdns",
            "/registerdns", "/setclassid", "/setclassid6",
            "-release", "-release6", "-renew", "-renew6", "-flushdns",
            "-registerdns", "-setclassid", "-setclassid6",
        }
        for a in args:
            al = a.lower()
            if al in forbidden_ipcfg or al.startswith(("/setclassid", "-setclassid")):
                return f"ipconfig mutating option '{a}' is not allowed in readonly mode"
        return None

    if base == "route":
        pos = [a.lower() for a in args if not a.startswith(("-", "/"))]
        if not pos or pos[0] != "print":
            return "route is restricted to 'route print' in readonly mode"
        return None

    if base == "arp":
        for a in args:
            if a.lower() in ("-d", "/d", "-s", "/s"):
                return f"arp mutating option '{a}' is not allowed in readonly mode"
        return None

    if base in ("net", "net1"):
        if not args:
            return "net requires a read-only subcommand in readonly mode"
        sub = args[0].lower()
        rest = args[1:]
        rest_low = [a.lower() for a in rest]
        if sub in ("view", "statistics", "stats", "config", "accounts", "session", "sessions"):
            if any(a.startswith("/") for a in rest_low):
                return f"net {sub} option is not allowed in readonly mode"
            return None
        if sub in ("start", "use"):
            if rest:
                return f"net {sub} with arguments is not allowed in readonly mode"
            return None
        if sub in ("user", "localgroup", "group"):
            if len(rest) > 1 or any(a.startswith("/") for a in rest_low):
                return f"net {sub} modification is not allowed in readonly mode"
            return None
        if sub == "share":
            if len(rest) > 1 or any("=" in a or a.startswith("/") for a in rest_low):
                return "net share modification is not allowed in readonly mode"
            return None
        return f"net subcommand '{sub}' is not allowed in readonly mode"

    if base == "wmic":
        args_low = [a.lower() for a in args]
        for a in args_low:
            if a in ("call", "delete", "create", "set") or a.startswith(("/output", "/append", "/record")):
                return f"wmic mutating verb/option '{a}' is not allowed in readonly mode"
        if not any(a in ("get", "list", "assoc") for a in args_low):
            return "wmic is restricted to get/list/assoc queries in readonly mode"
        return None

    if base == "reg":
        if not args or args[0].lower() != "query":
            return "reg is restricted to 'reg query' in readonly mode"
        return None

    if base == "schtasks":
        args_low = [a.lower() for a in args]
        if any(a in ("/create", "/delete", "/change", "/run", "/end", "-create", "-delete", "-change", "-run", "-end") for a in args_low):
            return "schtasks mutating option is not allowed in readonly mode"
        if "/query" not in args_low and "-query" not in args_low:
            return "schtasks is restricted to /query in readonly mode"
        return None

    if base == "fsutil":
        if args and args[0].lower() == "fsinfo":
            return None
        if len(args) >= 2 and args[0].lower() == "volume" and args[1].lower() == "diskfree":
            return None
        return "fsutil is restricted to fsinfo or 'volume diskfree' in readonly mode"

    if base == "attrib":
        if any(a.startswith(("+", "-")) for a in args):
            return "attrib modification is not allowed in readonly mode"
        return None

    if base == "icacls":
        forbidden_icacls = (
            "/grant", "/deny", "/remove", "/setowner", "/reset",
            "/inheritance", "/restore", "/save", "/substitute", "/setintegritylevel",
        )
        for a in args:
            al = a.lower()
            if any(al == f or al.startswith(f + ":") for f in forbidden_icacls):
                return f"icacls mutating option '{a}' is not allowed in readonly mode"
        return None

    if base == "curl":
        return _validate_curl_args(args)

    if base == "java":
        if args not in (["-version"], ["--version"]):
            return "java is restricted to -version in readonly mode"
        return None

    if base == "jcmd":
        if not args or args == ["-l"]:
            return None
        allowed_jcmd = {
            "VM.version", "VM.flags", "VM.command_line", "VM.system_properties",
            "VM.uptime", "VM.info", "VM.native_memory", "GC.heap_info",
            "GC.class_histogram", "Thread.print", "PerfCounter.print", "help",
        }
        if len(args) == 2 and args[1] in allowed_jcmd:
            return None
        return "jcmd is restricted to read-only diagnostic subcommands in readonly mode"

    if base == "jmap":
        allowed_jmap = {"-heap", "-histo", "-histo:live", "-clstats", "-finalizerinfo"}
        if any(a.startswith("-dump") for a in args):
            return "jmap -dump is not allowed in readonly mode"
        if not any(a in allowed_jmap for a in args):
            return "jmap is restricted to -heap/-histo/-clstats/-finalizerinfo in readonly mode"
        return None

    if base in ("docker", "crictl"):
        allowed_ctr = {"ps", "logs", "inspect", "stats", "top", "images", "version", "info"}
        pos = [a.lower() for a in args if not a.startswith("-")]
        if not pos or pos[0] not in allowed_ctr:
            return f"{base} is restricted to read-only subcommands in readonly mode"
        return None

    if base == "kubectl":
        allowed_kube = {"get", "describe", "logs", "top", "version", "cluster-info"}
        pos = [a.lower() for a in args if not a.startswith("-")]
        if not pos or pos[0] not in allowed_kube:
            return "kubectl is restricted to get/describe/logs/top/version/cluster-info in readonly mode"
        return None

    return f"command '{cmd_tok}' is not allowed in readonly mode"


def validate_readonly_command(cmd: str, target_os: str = "") -> str | None:
    """Return an error reason if command is not strictly read-only for the target OS."""
    if not cmd or not cmd.strip():
        return "command must not be empty"
    if is_windows_os(target_os):
        segments, err = _split_windows_readonly_segments(cmd)
        if err or not segments:
            return err or "invalid command"
        for seg in segments:
            seg_err = _validate_windows_readonly_segment(seg)
            if seg_err:
                return seg_err
        return None

    segments, err = _split_readonly_segments(cmd)
    if err or not segments:
        return err or "invalid command"
    for seg in segments:
        seg_err = _validate_readonly_segment(seg)
        if seg_err:
            return seg_err
    return None


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name, "").strip().lower()
    if not val:
        return default
    return val in ("1", "true", "yes", "on")


def _parse_bool_value(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if not s:
        return default
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    return default


def _parse_optional_int(val: Any) -> int | None:
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError("must be an integer")
    if isinstance(val, str) and not val.strip():
        return None
    return int(val)


def build_ssl_context(
    tls_cert: str = "",
    tls_key: str = "",
    tls_client_ca: str = "",
) -> ssl.SSLContext | None:
    """Build a TLS 1.2+ server SSLContext when native TLS certificate options are provided."""
    cert_path = (tls_cert or "").strip()
    key_path = (tls_key or "").strip()
    ca_path = (tls_client_ca or "").strip()

    if not cert_path and not key_path and not ca_path:
        return None
    if not cert_path:
        raise ValueError("--tls-cert (or MCP_HUB_TLS_CERT) is required to enable native TLS")
    if not Path(cert_path).is_file():
        raise FileNotFoundError(f"TLS certificate file not found: {cert_path}")
    if key_path and not Path(key_path).is_file():
        raise FileNotFoundError(f"TLS private key file not found: {key_path}")
    if ca_path and not Path(ca_path).is_file():
        raise FileNotFoundError(f"TLS client CA file not found: {ca_path}")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path or None)
    if ca_path:
        ctx.load_verify_locations(cafile=ca_path)
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _find_openssl_bin() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    if os.name == "nt":
        for candidate in (
            r"C:\Program Files\Git\usr\bin\openssl.exe",
            r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        ):
            if Path(candidate).is_file():
                return candidate
    return None


def ensure_self_signed_cert(
    tls_dir: Path | str,
    public_url: str = "",
    host: str = "",
) -> tuple[str, str]:
    """Ensure a persistent 10-year self-signed certificate exists (reused across restarts)."""
    target_dir = Path(tls_dir).resolve()
    cert_path = target_dir / "selfsigned.pem"
    key_path = target_dir / "selfsigned.key"

    if cert_path.is_file() and key_path.is_file():
        try:
            probe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            probe.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            return str(cert_path), str(key_path)
        except Exception:
            pass

    openssl_bin = _find_openssl_bin()
    if not openssl_bin:
        raise RuntimeError(
            "openssl is required for --tls-self-signed (install openssl or provide --tls-cert/--tls-key)"
        )

    target_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target_dir, 0o700)
    except OSError:
        pass

    cn = "localhost"
    candidate_host = ""
    if public_url.strip():
        parsed = urlparse(public_url.strip() if "://" in public_url else f"https://{public_url.strip()}")
        candidate_host = (parsed.hostname or "").strip()
    if not candidate_host and host.strip() and host.strip() not in ("0.0.0.0", "::", "*"):
        candidate_host = host.strip()

    san_entries: list[str] = ["DNS:localhost", "IP:127.0.0.1"]
    if candidate_host:
        cn = candidate_host
        try:
            ipaddress.ip_address(candidate_host)
            entry = f"IP:{candidate_host}"
        except ValueError:
            entry = f"DNS:{candidate_host}"
        if entry not in san_entries:
            san_entries.insert(0, entry)

    base_cmd = [
        openssl_bin,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-days",
        "3650",
        "-nodes",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-subj",
        f"/CN={cn}",
    ]
    proc = subprocess.run(
        [*base_cmd, "-addext", f"subjectAltName={','.join(san_entries)}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        # Fallback for older OpenSSL (<1.1.1) without -addext
        proc = subprocess.run(
            base_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
    if proc.returncode != 0 or not cert_path.is_file() or not key_path.is_file():
        err_detail = (proc.stderr or proc.stdout or "unknown openssl error").strip()
        raise RuntimeError(f"Failed to generate self-signed TLS certificate: {err_detail}")

    try:
        os.chmod(key_path, 0o600)
        os.chmod(cert_path, 0o644)
    except OSError:
        pass
    return str(cert_path), str(key_path)


CF_TUNNEL_MODES = ("off", "quick", "token", "config")
CF_TUNNEL_PROTOCOLS = ("auto", "http2", "quic")
CF_TUNNEL_EDGE_IPS = ("auto", "4", "6")

_CF_QUICK_URL_RE = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com(?::\d+)?")
_CF_CONN_REGISTERED_RE = re.compile(
    r"Registered tunnel connection|Connection\s+[a-f0-9-]+\s+registered",
    re.IGNORECASE,
)
_CF_CONN_UNREGISTERED_RE = re.compile(
    r"Unregistered tunnel connection|Connection\s+[a-f0-9-]+\s+(?:terminated|closed|disconnected)",
    re.IGNORECASE,
)
_CF_LOCATION_RE = re.compile(r"\blocation=([a-zA-Z0-9._-]+)")
_CF_PROTOCOL_RE = re.compile(r"\b(?:protocol=|Initial protocol\s+)(quic|http2)\b", re.IGNORECASE)
_CF_TOKEN_ARG_RE = re.compile(r"((?:--token|TUNNEL_TOKEN)[=\s]+)([^\s\"']+)")
_CF_FATAL_ERR_RE = re.compile(
    r"Provided Tunnel token is not valid|not a valid token|failed to parse token|invalid tunnel token|unauthorized",
    re.IGNORECASE,
)


def normalize_cf_tunnel_mode(raw_mode: str = "", token: str = "", config_path: str = "") -> str:
    """Normalize Cloudflare Tunnel mode ('off', 'quick', 'token', or 'config')."""
    val = (raw_mode or "").strip().lower()
    if not val:
        if (token or "").strip():
            return "token"
        if (config_path or "").strip():
            return "config"
        return "off"
    if val in ("off", "none", "disabled", "disable", "0", "false", "no"):
        return "off"
    if val in ("quick", "try", "trycloudflare", "ephemeral", "temp"):
        return "quick"
    if val in ("token", "named", "managed", "run"):
        return "token"
    if val in ("config", "local", "file", "yaml", "yml", "oauth", "login"):
        return "config"
    raise ValueError(f"unsupported Cloudflare Tunnel mode '{raw_mode}' (expected: off, quick, token, config)")


def normalize_cf_tunnel_protocol(raw: str = "") -> str:
    """Normalize cloudflared transport protocol ('auto', 'http2', or 'quic')."""
    val = (raw or "").strip().lower()
    if not val or val == "auto":
        return "auto"
    if val in ("http2", "quic"):
        return val
    raise ValueError(f"unsupported Cloudflare Tunnel protocol '{raw}' (expected: auto, http2, quic)")


def normalize_cf_tunnel_edge_ip(raw: str = "") -> str:
    """Normalize cloudflared edge IP version ('auto', '4', or '6')."""
    val = (raw or "").strip().lower()
    if not val or val == "auto":
        return "auto"
    if val in ("4", "ipv4"):
        return "4"
    if val in ("6", "ipv6"):
        return "6"
    raise ValueError(f"unsupported Cloudflare Tunnel edge IP version '{raw}' (expected: auto, 4, 6)")


def extract_cf_tunnel_id(token: str) -> str:
    """Safely extract non-secret tunnel UUID ('t') from a Cloudflare Tunnel token if present."""
    raw = (token or "").strip()
    if not raw:
        return ""
    try:
        padded = raw + "=" * ((4 - len(raw) % 4) % 4)
        decoded = base64.b64decode(padded.encode("ascii"), validate=False)
        obj = json.loads(decoded.decode("utf-8", errors="strict"))
        if isinstance(obj, dict):
            tid = str(obj.get("t") or "").strip()
            if tid and len(tid) <= 64 and re.match(r"^[a-zA-Z0-9-]+$", tid):
                return tid
    except Exception:
        pass
    return ""


def extract_cf_config_info(config_path: str) -> tuple[str, str]:
    """Extract (tunnel_id, first_public_https_url) from a local cloudflared config.yml."""
    p = Path(config_path)
    if not config_path or not p.is_file():
        return "", ""
    tid = ""
    public_url = ""
    try:
        for raw_line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            m_tid = re.match(r"^tunnel\s*:\s*['\"]?([a-zA-Z0-9._-]+)['\"]?$", line)
            if m_tid and not tid:
                tid = m_tid.group(1).strip()
                continue
            m_host = re.match(r"^-?\s*hostname\s*:\s*['\"]?([a-zA-Z0-9.-]+)['\"]?$", line)
            if m_host and not public_url:
                host = m_host.group(1).strip().rstrip(".")
                if host and "*" not in host:
                    public_url = f"https://{host}"
    except Exception:
        pass
    return tid, public_url


def extract_ingress_hostname(line: str, origin_url: str = "") -> str:
    """Extract public https://<hostname> from cloudflared 'Updated to new configuration' log lines."""
    if not line or "ingress" not in line:
        return ""
    cfg_obj: dict[str, Any] | None = None

    stripped = line.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            outer = json.loads(stripped)
            if isinstance(outer, dict):
                raw_cfg = outer.get("config")
                if isinstance(raw_cfg, str):
                    parsed = json.loads(raw_cfg)
                    if isinstance(parsed, dict):
                        cfg_obj = parsed
                elif isinstance(raw_cfg, dict):
                    cfg_obj = raw_cfg
        except Exception:
            cfg_obj = None

    if cfg_obj is None:
        m_quoted = re.search(r'\bconfig="((?:\\.|[^"\\])*)"', line)
        if m_quoted:
            try:
                unescaped = json.loads(f'"{m_quoted.group(1)}"')
                parsed = json.loads(unescaped)
                if isinstance(parsed, dict):
                    cfg_obj = parsed
            except Exception:
                cfg_obj = None

    if cfg_obj is None:
        idx = line.find("config={")
        if idx != -1:
            candidate = line[idx + len("config="):]
            try:
                parsed, _ = json.JSONDecoder().raw_decode(candidate)
                if isinstance(parsed, dict):
                    cfg_obj = parsed
            except Exception:
                cfg_obj = None

    if not isinstance(cfg_obj, dict):
        return ""
    ingress = cfg_obj.get("ingress")
    if not isinstance(ingress, list):
        return ""

    origin_port = ""
    if origin_url:
        try:
            u = urlparse(origin_url if "://" in origin_url else f"http://{origin_url}")
            if u.port:
                origin_port = str(u.port)
        except Exception:
            pass

    fallback_host = ""
    for rule in ingress:
        if not isinstance(rule, dict):
            continue
        host = str(rule.get("hostname") or "").strip().rstrip(".")
        if not host or "*" in host or "://" in host or "/" in host:
            continue
        service = str(rule.get("service") or "").strip().lower()
        if not fallback_host:
            fallback_host = host
        if origin_url and service.rstrip("/") == origin_url.strip().rstrip("/").lower():
            return f"https://{host}"
        if origin_port and service.endswith(f":{origin_port}"):
            return f"https://{host}"
    return f"https://{fallback_host}" if fallback_host else ""


def find_cloudflared_bin(explicit_bin: str = "", base_dir: Path | None = None) -> str | None:
    """Locate cloudflared executable from explicit path, PATH, local .bin, or standard locations."""
    explicit = (explicit_bin or "").strip()
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return str(p.resolve())
        found = shutil.which(explicit)
        return found

    found = shutil.which("cloudflared")
    if found:
        return found

    root = (base_dir or BASE_DIR).resolve()
    bin_name = "cloudflared.exe" if os.name == "nt" else "cloudflared"
    local_candidate = root / ".bin" / bin_name
    if local_candidate.is_file():
        return str(local_candidate)

    if os.name == "nt":
        candidates = (
            r"C:\Program Files\cloudflared\cloudflared.exe",
            r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
        )
    else:
        candidates = (
            "/usr/local/bin/cloudflared",
            "/usr/bin/cloudflared",
            "/opt/homebrew/bin/cloudflared",
        )
    for cand in candidates:
        if Path(cand).is_file():
            return cand
    return None


def build_cloudflared_command(
    bin_path: str,
    mode: str,
    origin_url: str = "",
    token: str = "",
    config_path: str = "",
    protocol: str = "auto",
    edge_ip_version: str = "auto",
    no_tls_verify: bool = False,
) -> tuple[list[str], dict[str, str]]:
    """Build cloudflared argv and extra env (passes token via TUNNEL_TOKEN env, never argv)."""
    norm_mode = normalize_cf_tunnel_mode(mode, token if not mode else "", config_path if not mode else "")
    norm_proto = normalize_cf_tunnel_protocol(protocol)
    norm_ip = normalize_cf_tunnel_edge_ip(edge_ip_version)
    if norm_mode == "off":
        raise ValueError("Cloudflare Tunnel mode is 'off'")
    if not (bin_path or "").strip():
        raise ValueError("cloudflared binary path is required")

    cmd: list[str] = [bin_path, "--no-autoupdate", "tunnel"]
    if norm_mode == "config":
        cfg = (config_path or "").strip()
        if not cfg:
            raise ValueError("--cf-tunnel-config (or MCP_HUB_CF_TUNNEL_CONFIG) is required for config mode")
        cmd.extend(["--config", cfg])
    if norm_proto in ("http2", "quic"):
        cmd.extend(["--protocol", norm_proto])
    if norm_ip in ("4", "6"):
        cmd.extend(["--edge-ip-version", norm_ip])

    extra_env: dict[str, str] = {}
    if norm_mode == "quick":
        target_origin = (origin_url or "").strip()
        if not target_origin:
            raise ValueError("origin_url is required for Cloudflare Quick Tunnel")
        if no_tls_verify or target_origin.lower().startswith("https://"):
            cmd.append("--no-tls-verify")
        cmd.extend(["--url", target_origin])
    elif norm_mode == "token":
        tok = (token or "").strip()
        if not tok:
            raise ValueError("--cf-tunnel-token (or MCP_HUB_CF_TUNNEL_TOKEN) is required for token mode")
        cmd.append("run")
        extra_env["TUNNEL_TOKEN"] = tok
    elif norm_mode == "config":
        cmd.append("run")

    return cmd, extra_env


class CloudflareTunnelManager:
    """Supervises an embedded cloudflared subprocess for NAT / no-public-IP deployments."""

    def __init__(
        self,
        mode: str,
        origin_url: str,
        token: str = "",
        config_path: str = "",
        public_url: str = "",
        bin_path: str = "",
        protocol: str = "auto",
        edge_ip_version: str = "auto",
        no_tls_verify: bool = False,
        on_public_url: Callable[[str], None] | None = None,
        max_log_lines: int = 80,
        base_backoff: float = 2.0,
        max_backoff: float = 30.0,
    ) -> None:
        self.mode = normalize_cf_tunnel_mode(mode, token if not mode else "", config_path if not mode else "")
        if self.mode == "off":
            raise ValueError("CloudflareTunnelManager requires mode 'quick', 'token', or 'config'")
        self.origin_url = origin_url.strip().rstrip("/")
        self.token = (token or "").strip()
        self.config_path = (config_path or "").strip()
        self.configured_public_url = (public_url or "").strip().rstrip("/")
        self.protocol = normalize_cf_tunnel_protocol(protocol)
        self.edge_ip_version = normalize_cf_tunnel_edge_ip(edge_ip_version)
        self.no_tls_verify = bool(no_tls_verify)
        self.on_public_url = on_public_url
        self.base_backoff = max(0.05, float(base_backoff))
        self.max_backoff = max(self.base_backoff, float(max_backoff))

        if self.mode == "config":
            if not self.config_path:
                raise ValueError("--cf-tunnel-config (or MCP_HUB_CF_TUNNEL_CONFIG) is required for config mode")
            if not Path(self.config_path).is_file():
                raise FileNotFoundError(f"Cloudflare Tunnel config file not found: {self.config_path}")

        resolved_bin = find_cloudflared_bin(bin_path)
        if not resolved_bin:
            raise FileNotFoundError(
                "cloudflared binary not found in PATH or local .bin/. "
                "Install cloudflared or run 'bash deploy/setup_cf_tunnel.sh' (or pass --cf-tunnel-bin)."
            )
        self.bin_path = resolved_bin
        # Validate command & token/config up front so misconfigurations fail fast.
        self._cmd, self._extra_env = build_cloudflared_command(
            bin_path=self.bin_path,
            mode=self.mode,
            origin_url=self.origin_url,
            token=self.token,
            config_path=self.config_path,
            protocol=self.protocol,
            edge_ip_version=self.edge_ip_version,
            no_tls_verify=self.no_tls_verify,
        )
        cfg_public_url = ""
        if self.mode == "token":
            self._tunnel_id = extract_cf_tunnel_id(self.token)
        elif self.mode == "config":
            self._tunnel_id, cfg_public_url = extract_cf_config_info(self.config_path)
        else:
            self._tunnel_id = ""

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._wakeup_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._reconnect_requested = False

        self._status = "stopped"
        self._public_url = self.configured_public_url or cfg_public_url
        self._pid: int | None = None
        self._started_at: float | None = None
        self._connected_at: float | None = None
        self._restart_count = 0
        self._active_connections = 0
        self._edge_locations: list[str] = []
        self._active_protocol = ""
        self._last_error = ""
        self._last_exit_code: int | None = None
        self._logs: deque[str] = deque(maxlen=max(10, int(max_log_lines)))

    def _scrub_text(self, text: str) -> str:
        out = text
        if self.token and self.token in out:
            out = out.replace(self.token, "[REDACTED]")
        out = _CF_TOKEN_ARG_RE.sub(r"\1[REDACTED]", out)
        return out

    def _append_log_locked(self, line: str) -> None:
        cleaned = self._scrub_text(line).strip()
        if cleaned:
            self._logs.append(cleaned)

    def _terminate_proc(self, proc: subprocess.Popen[str] | None) -> None:
        if proc is None or proc.poll() is not None:
            return
        if os.name == "nt" and self.bin_path.lower().endswith((".cmd", ".bat")):
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
                return
            except Exception:
                pass
        try:
            proc.terminate()
        except OSError:
            return
        try:
            proc.wait(timeout=3.0)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except OSError:
                pass

    def _wait_backoff(self, seconds: float) -> bool:
        """Wait for backoff duration; return True if stop requested, False to continue."""
        deadline = time.time() + seconds
        while not self._stop_event.is_set():
            remaining = deadline - time.time()
            if remaining <= 0:
                return False
            if self._wakeup_event.wait(timeout=min(remaining, 0.25)):
                self._wakeup_event.clear()
                return self._stop_event.is_set()
        return True

    def _process_log_line(self, line: str) -> bool:
        """Parse a cloudflared output line and update state; returns True if healthy."""
        url_callback_arg: str | None = None
        became_healthy = False

        with self._lock:
            self._append_log_locked(line)

            proto_m = _CF_PROTOCOL_RE.search(line)
            if proto_m:
                self._active_protocol = proto_m.group(1).lower()

            if self.mode == "quick":
                url_m = _CF_QUICK_URL_RE.search(line)
                if url_m:
                    discovered = url_m.group(0).rstrip("/")
                    prev_url = self._public_url
                    self._public_url = self.configured_public_url or discovered
                    self._status = "running"
                    self._last_error = ""
                    if self._connected_at is None:
                        self._connected_at = time.time()
                    self._ready_event.set()
                    became_healthy = True
                    if discovered != prev_url and not self.configured_public_url:
                        url_callback_arg = discovered
            elif not self.configured_public_url and "ingress" in line:
                inferred = extract_ingress_hostname(line, self.origin_url)
                if inferred and inferred != self._public_url:
                    self._public_url = inferred
                    url_callback_arg = inferred

            if _CF_CONN_REGISTERED_RE.search(line):
                self._active_connections += 1
                loc_m = _CF_LOCATION_RE.search(line)
                if loc_m:
                    loc = loc_m.group(1)
                    if loc not in self._edge_locations:
                        self._edge_locations.append(loc)
                        if len(self._edge_locations) > 8:
                            self._edge_locations = self._edge_locations[-8:]
                self._status = "running"
                self._last_error = ""
                if self._connected_at is None:
                    self._connected_at = time.time()
                if self.mode in ("token", "config") or self._public_url:
                    self._ready_event.set()
                became_healthy = True
            elif _CF_CONN_UNREGISTERED_RE.search(line):
                self._active_connections = max(0, self._active_connections - 1)
            elif (
                " ERR " in line
                or line.startswith("ERR ")
                or "Provided Tunnel token is not valid" in line
                or "failed to" in line.lower()
                or "unauthorized" in line.lower()
            ):
                self._last_error = line[:300]

        if url_callback_arg and self.on_public_url is not None:
            try:
                self.on_public_url(url_callback_arg)
            except Exception:
                pass
        return became_healthy

    def _supervisor_loop(self) -> None:
        backoff = self.base_backoff
        first_attempt = True
        while not self._stop_event.is_set():
            if not first_attempt:
                with self._lock:
                    self._restart_count += 1
            first_attempt = False

            with self._lock:
                self._reconnect_requested = False
                self._status = "starting"
                self._active_connections = 0
                self._edge_locations = []
                self._pid = None
                self._connected_at = None
                if self.mode == "quick":
                    self._public_url = self.configured_public_url
                self._ready_event.clear()

            env = os.environ.copy()
            env.update(self._extra_env)

            try:
                proc = subprocess.Popen(
                    self._cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    env=env,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
            except Exception as exc:
                with self._lock:
                    self._status = "error"
                    self._last_error = f"failed to spawn cloudflared: {exc}"
                    self._append_log_locked(f"[hub-tunnel] {self._last_error}")
                if self._wait_backoff(backoff):
                    break
                backoff = min(self.max_backoff, backoff * 2.0)
                continue

            with self._lock:
                self._proc = proc
                self._pid = proc.pid
                self._started_at = time.time()
                self._append_log_locked(
                    f"[hub-tunnel] started cloudflared pid={proc.pid} mode={self.mode} protocol={self.protocol}"
                )

            became_healthy = False
            if proc.stdout is not None:
                try:
                    for raw_line in proc.stdout:
                        line = self._scrub_text(raw_line.rstrip("\r\n"))
                        if not line:
                            continue
                        if self._process_log_line(line):
                            became_healthy = True
                            backoff = self.base_backoff
                except Exception:
                    pass
                finally:
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass

            exit_code = proc.wait()
            with self._lock:
                self._proc = None
                self._pid = None
                self._last_exit_code = exit_code
                self._active_connections = 0
                self._connected_at = None
                reconnect_now = self._reconnect_requested
                self._reconnect_requested = False

            if self._stop_event.is_set():
                with self._lock:
                    self._status = "stopped"
                    self._append_log_locked(f"[hub-tunnel] cloudflared stopped (exit_code={exit_code})")
                break

            if reconnect_now:
                with self._lock:
                    self._status = "reconnecting"
                    self._append_log_locked(
                        f"[hub-tunnel] reconnecting cloudflared on request (prev exit_code={exit_code})"
                    )
                backoff = self.base_backoff
                continue

            with self._lock:
                if not self._last_error:
                    self._last_error = f"cloudflared exited unexpectedly (code={exit_code})"
                is_fatal = bool(_CF_FATAL_ERR_RE.search(self._last_error))
                self._status = "error" if is_fatal else "reconnecting"
                self._append_log_locked(
                    f"[hub-tunnel] cloudflared exited (code={exit_code}), retrying in {backoff:.1f}s"
                )

            if self._wait_backoff(backoff):
                break
            if not became_healthy:
                backoff = min(self.max_backoff, backoff * 2.0)

        with self._lock:
            self._status = "stopped"
            self._proc = None
            self._pid = None
            self._active_connections = 0

    def start(self, wait_ready_seconds: float = 0.0) -> bool:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                already_ready = self._ready_event.is_set()
                return already_ready
            self._stop_event.clear()
            self._wakeup_event.clear()
            self._ready_event.clear()
            self._status = "starting"
            self._thread = threading.Thread(
                target=self._supervisor_loop,
                name="cf-tunnel-supervisor",
                daemon=True,
            )
            self._thread.start()
        if wait_ready_seconds > 0:
            return self._ready_event.wait(timeout=wait_ready_seconds)
        return True

    def reconnect(self) -> dict[str, Any]:
        with self._lock:
            if self._stop_event.is_set() or self._thread is None or not self._thread.is_alive():
                return self.get_status(include_logs=False)
            self._reconnect_requested = True
            self._status = "reconnecting"
            self._last_error = ""
            proc = self._proc
            self._wakeup_event.set()
        self._terminate_proc(proc)
        return self.get_status(include_logs=False)

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            self._stop_event.set()
            self._wakeup_event.set()
            proc = self._proc
            thread = self._thread
        self._terminate_proc(proc)
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        with self._lock:
            self._status = "stopped"
            self._proc = None
            self._pid = None
            self._active_connections = 0
            self._connected_at = None

    def get_status(self, include_logs: bool = False) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            ref_ts = self._connected_at or self._started_at
            uptime = int(max(0, now - ref_ts)) if (ref_ts is not None and self._status == "running") else 0
            data: dict[str, Any] = {
                "enabled": True,
                "mode": self.mode,
                "status": self._status,
                "public_url": self._public_url,
                "origin_url": self.origin_url,
                "protocol": self.protocol,
                "active_protocol": self._active_protocol or self.protocol,
                "edge_ip_version": self.edge_ip_version,
                "tunnel_id": self._tunnel_id,
                "binary": self.bin_path,
                "pid": self._pid,
                "active_connections": self._active_connections,
                "edge_locations": list(self._edge_locations),
                "restart_count": self._restart_count,
                "uptime_seconds": uptime,
                "connected_at": self._connected_at,
                "last_error": self._last_error,
                "last_exit_code": self._last_exit_code,
            }
            if include_logs:
                data["logs"] = list(self._logs)
            return data


def _b64_encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8", errors="replace")).decode("ascii")


def _b64_decode(data: str) -> str:
    if not data:
        return ""
    return base64.b64decode(data.encode("ascii")).decode("utf-8", errors="replace")


def _parse_line_kv(body: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw_line in body.decode("utf-8", errors="replace").splitlines():
        if "=" not in raw_line:
            continue
        key, val = raw_line.split("=", 1)
        result[key.strip()] = val.strip()
    return result


def parse_version(version_str: str) -> tuple[int, ...]:
    cleaned = (version_str or "").strip().lstrip("vV")
    if not cleaned:
        return (0,)
    parts: list[int] = []
    for seg in cleaned.split("."):
        m = re.match(r"^(\d+)", seg.strip())
        if not m:
            break
        parts.append(int(m.group(1)))
    return tuple(parts) if parts else (0,)


def is_newer_version(latest: str, current: str) -> bool:
    latest_t = parse_version(latest)
    current_t = parse_version(current)
    max_len = max(len(latest_t), len(current_t))
    latest_padded = latest_t + (0,) * (max_len - len(latest_t))
    current_padded = current_t + (0,) * (max_len - len(current_t))
    return latest_padded > current_padded


def _github_headers(github_token: str = "") -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"{SERVER_NAME}/{SERVER_VERSION}",
    }
    tok = (github_token or os.environ.get("MCP_HUB_GITHUB_TOKEN", "")).strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def _github_get_json(url: str, headers: dict[str, str], timeout: int = 15) -> Any:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace")
        msg = f"GitHub API HTTP {exc.code}"
        try:
            err_obj = json.loads(raw_err)
            if isinstance(err_obj, dict) and err_obj.get("message"):
                msg = f"{msg}: {err_obj['message']}"
        except Exception:
            if raw_err:
                msg = f"{msg}: {raw_err[:200]}"
        raise RuntimeError(msg) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"GitHub API request failed: {exc.reason}") from exc


def _select_release_download_url(release_obj: dict[str, Any]) -> tuple[str, str]:
    assets = release_obj.get("assets") or []
    if isinstance(assets, list):
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "")
            dl_url = str(asset.get("browser_download_url") or "")
            if dl_url and name.lower().endswith((".tar.gz", ".tgz")):
                return dl_url, name
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "")
            dl_url = str(asset.get("browser_download_url") or "")
            if dl_url and name.lower().endswith(".zip"):
                return dl_url, name

    tar_url = str(release_obj.get("tarball_url") or "")
    if tar_url:
        return tar_url, f"{release_obj.get('tag_name') or 'source'}.tar.gz"
    zip_url = str(release_obj.get("zipball_url") or "")
    if zip_url:
        return zip_url, f"{release_obj.get('tag_name') or 'source'}.zip"
    return "", ""


def fetch_release_info(
    repo: str,
    tag: str = "",
    github_token: str = "",
    api_base: str = "",
    include_releases: bool = False,
    timeout: int = 15,
) -> dict[str, Any]:
    repo_clean = (repo or DEFAULT_GITHUB_REPO).strip()
    if not REPO_NAME_RE.match(repo_clean):
        raise ValueError(f"invalid GitHub repo format: '{repo_clean}' (expected owner/repo)")

    base = (api_base or os.environ.get("MCP_HUB_GITHUB_API_BASE", "") or GITHUB_API_BASE).strip().rstrip("/")
    headers = _github_headers(github_token)
    tag_clean = (tag or "").strip()
    if tag_clean:
        release_url = f"{base}/repos/{repo_clean}/releases/tags/{tag_clean}"
    else:
        release_url = f"{base}/repos/{repo_clean}/releases/latest"

    rel = _github_get_json(release_url, headers, timeout=timeout)
    if not isinstance(rel, dict) or not rel.get("tag_name"):
        raise RuntimeError("unexpected release response from GitHub API")

    tag_name = str(rel.get("tag_name") or "")
    latest_version = tag_name.lstrip("vV")
    download_url, asset_name = _select_release_download_url(rel)
    if not download_url:
        raise RuntimeError(f"release '{tag_name}' has no downloadable archive")

    result: dict[str, Any] = {
        "ok": True,
        "repo": repo_clean,
        "current_version": SERVER_VERSION,
        "tag_name": tag_name,
        "latest_version": latest_version,
        "name": str(rel.get("name") or tag_name),
        "release_notes": str(rel.get("body") or ""),
        "html_url": str(rel.get("html_url") or f"https://github.com/{repo_clean}/releases/tag/{tag_name}"),
        "published_at": str(rel.get("published_at") or ""),
        "prerelease": bool(rel.get("prerelease", False)),
        "download_url": download_url,
        "asset_name": asset_name,
        "has_update": is_newer_version(latest_version, SERVER_VERSION),
    }

    if include_releases:
        releases_list: list[dict[str, Any]] = []
        try:
            raw_list = _github_get_json(f"{base}/repos/{repo_clean}/releases?per_page=10", headers, timeout=timeout)
            if isinstance(raw_list, list):
                for item in raw_list:
                    if not isinstance(item, dict) or item.get("draft"):
                        continue
                    t = str(item.get("tag_name") or "")
                    if not t:
                        continue
                    releases_list.append({
                        "tag_name": t,
                        "version": t.lstrip("vV"),
                        "name": str(item.get("name") or t),
                        "published_at": str(item.get("published_at") or ""),
                        "html_url": str(item.get("html_url") or ""),
                        "prerelease": bool(item.get("prerelease", False)),
                    })
        except Exception:
            pass
        result["releases"] = releases_list

    return result


def _safe_extract_archive(archive_path: Path, dest_dir: Path) -> Path:
    dest_resolved = dest_dir.resolve()

    def _validate_target(rel_name: str) -> Path:
        norm = rel_name.replace("\\", "/").lstrip("/")
        if not norm or norm == ".":
            return dest_resolved
        target = (dest_resolved / norm).resolve()
        if target != dest_resolved and dest_resolved not in target.parents:
            raise ValueError(f"unsafe archive entry path: {rel_name}")
        return target

    if tarfile.is_tarfile(archive_path):
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk():
                    raise ValueError(f"refusing symlink/hardlink in archive: {member.name}")
                if member.isdev() or member.isfifo() or member.ischr() or member.isblk():
                    raise ValueError(f"refusing special device entry in archive: {member.name}")
                target = _validate_target(member.name)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    src_f = tf.extractfile(member)
                    if src_f is None:
                        continue
                    with src_f, open(target, "wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)
    elif zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError(f"refusing symlink in zip archive: {info.filename}")
                target = _validate_target(info.filename)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src_f, open(target, "wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)
    else:
        raise ValueError("unsupported release archive format (expected .tar.gz or .zip)")

    if (dest_resolved / "hub.py").is_file():
        return dest_resolved
    for child in dest_resolved.iterdir():
        if child.is_dir() and (child / "hub.py").is_file():
            return child
    raise ValueError("extracted archive does not contain hub.py")


def _normalize_safe_update_relpath(raw_rel: Any) -> str | None:
    """Validate and normalize a relative update path inside an extracted release archive."""
    if not isinstance(raw_rel, str):
        return None
    rel = raw_rel.strip().replace("\\", "/")
    if not rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        return None
    parts = [p for p in rel.split("/") if p]
    if not parts:
        return None
    for part in parts:
        if part in (".", "..") or part.startswith(".") or part == "__pycache__":
            return None
    if parts[-1].endswith((".pyc", ".pyo")):
        return None
    return "/".join(parts)


def _extract_release_manifest(hub_py_path: Path) -> tuple[list[str], set[str]]:
    """Safely parse UPDATE_FILES / EXECUTABLE_FILES literals from an extracted hub.py via AST."""
    files: list[str] = []
    execs: set[str] = set()
    try:
        tree = ast.parse(hub_py_path.read_text(encoding="utf-8"), filename=str(hub_py_path))
    except Exception:
        return files, execs
    for node in tree.body:
        target_name = ""
        value_node = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value_node = node.value
        if target_name not in ("UPDATE_FILES", "EXECUTABLE_FILES") or value_node is None:
            continue
        try:
            literal = ast.literal_eval(value_node)
        except Exception:
            continue
        if isinstance(literal, (list, tuple, set, frozenset)):
            for item in literal:
                norm = _normalize_safe_update_relpath(item)
                if not norm:
                    continue
                if target_name == "UPDATE_FILES":
                    if norm not in files:
                        files.append(norm)
                else:
                    execs.add(norm)
    return files, execs


def _discover_release_update_files(pkg_root: Path) -> tuple[list[str], set[str]]:
    """Build the effective update file list from local defaults, target release manifest, and managed dirs."""
    pkg_resolved = pkg_root.resolve()
    release_files, release_execs = _extract_release_manifest(pkg_root / "hub.py")

    ordered_files: list[str] = []
    seen: set[str] = set()

    def _add_candidate(rel: str) -> None:
        norm = _normalize_safe_update_relpath(rel)
        if not norm or norm in seen:
            return
        raw_path = pkg_root / norm
        if raw_path.is_symlink():
            return
        candidate = raw_path.resolve()
        try:
            candidate.relative_to(pkg_resolved)
        except ValueError:
            return
        if candidate.is_file():
            seen.add(norm)
            ordered_files.append(norm)

    for rel in UPDATE_FILES:
        _add_candidate(rel)
    for rel in release_files:
        _add_candidate(rel)
    for managed in UPDATE_MANAGED_DIRS:
        managed_dir = pkg_root / managed
        if not managed_dir.is_dir() or managed_dir.is_symlink():
            continue
        for child in sorted(managed_dir.rglob("*")):
            if child.is_symlink() or not child.is_file():
                continue
            rel = child.relative_to(pkg_root).as_posix()
            _add_candidate(rel)

    exec_files = set(EXECUTABLE_FILES) | release_execs
    for rel in ordered_files:
        if rel.endswith(".sh") and (rel.startswith("agents/") or rel.startswith("deploy/")):
            exec_files.add(rel)

    return ordered_files, exec_files


def apply_release_update(
    repo: str,
    tag: str = "",
    target_dir: Path | None = None,
    github_token: str = "",
    api_base: str = "",
    force: bool = False,
    timeout: int = 60,
) -> dict[str, Any]:
    info = fetch_release_info(
        repo=repo,
        tag=tag,
        github_token=github_token,
        api_base=api_base,
        include_releases=False,
        timeout=min(timeout, 20),
    )
    tag_clean = (tag or "").strip()
    if not tag_clean and not force and not info["has_update"]:
        return {
            "ok": True,
            "updated": False,
            "already_latest": True,
            "current_version": SERVER_VERSION,
            "latest_version": info["latest_version"],
            "tag_name": info["tag_name"],
            "html_url": info["html_url"],
            "message": f"already on latest version ({SERVER_VERSION})",
        }

    dl_url = info["download_url"]
    if not dl_url.startswith(("http://", "https://")):
        raise ValueError(f"unsupported download URL scheme: {dl_url}")

    dest = (target_dir or BASE_DIR).resolve()
    headers = _github_headers(github_token)
    headers["Accept"] = "application/octet-stream, */*"

    with tempfile.TemporaryDirectory(prefix="ops_hub_upd_") as tmp_str:
        tmp_dir = Path(tmp_str)
        archive_name = info.get("asset_name") or "release.tar.gz"
        archive_path = tmp_dir / archive_name

        req = urllib.request.Request(dl_url, headers=headers, method="GET")
        total_read = 0
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(archive_path, "wb") as out_f:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > MAX_RELEASE_ARCHIVE_BYTES:
                        raise ValueError("release archive exceeds 50MB limit")
                    out_f.write(chunk)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"failed to download release archive: HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"failed to download release archive: {exc.reason}") from exc

        extract_dir = tmp_dir / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        pkg_root = _safe_extract_archive(archive_path, extract_dir)

        hub_candidate = pkg_root / "hub.py"
        if not hub_candidate.is_file() or not (pkg_root / "agents" / "join.sh").is_file():
            raise ValueError("release archive is missing required files (hub.py or agents/join.sh)")
        py_compile.compile(str(hub_candidate), doraise=True)

        backup_dir = dest / ".update_backup"
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
        backup_dir.mkdir(parents=True, exist_ok=True)

        files_to_update, exec_files = _discover_release_update_files(pkg_root)

        backed_up: list[str] = []
        created_new: list[str] = []
        updated_files: list[str] = []

        for rel in files_to_update:
            src = pkg_root / rel
            if not src.is_file():
                continue
            dst = dest / rel
            if dst.is_file():
                bak = backup_dir / rel
                bak.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dst, bak)
                backed_up.append(rel)
            else:
                created_new.append(rel)

        try:
            for rel in files_to_update:
                src = pkg_root / rel
                if not src.is_file():
                    continue
                dst = dest / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                if rel.endswith(".sh"):
                    raw_text = src.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
                    dst.write_bytes(raw_text.encode("utf-8"))
                else:
                    shutil.copy2(src, dst)
                if os.name != "nt" and rel in exec_files:
                    os.chmod(dst, 0o755)
                updated_files.append(rel)
        except Exception:
            for rel in backed_up:
                bak = backup_dir / rel
                dst = dest / rel
                if bak.is_file():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(bak, dst)
            for rel in created_new:
                dst = dest / rel
                if dst.is_file():
                    dst.unlink(missing_ok=True)
            raise

    return {
        "ok": True,
        "updated": True,
        "already_latest": False,
        "previous_version": SERVER_VERSION,
        "updated_version": info["latest_version"],
        "tag_name": info["tag_name"],
        "updated_files": updated_files,
        "html_url": info["html_url"],
        "release_notes": info["release_notes"],
    }


def _is_loopback_ip(ip_str: str) -> bool:
    raw = (ip_str or "").strip()
    if not raw:
        return False
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def _is_lan_ipv4(addr: ipaddress.IPv4Address, allow_loopback: bool = False) -> bool:
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_reserved:
        return False
    if addr.is_loopback:
        return allow_loopback
    # RFC1918 private networks or RFC6598 CGNAT / Tailscale / EasyTier virtual LAN (100.64.0.0/10)
    if addr.is_private:
        return True
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    return addr in cgnat


def _sanitize_lan_ips(raw_ips: Any, allow_loopback: bool = False, max_items: int = 8) -> list[str]:
    if isinstance(raw_ips, str):
        items = [s.strip() for s in raw_ips.split(",") if s.strip()]
    elif isinstance(raw_ips, (list, tuple)):
        items = [str(s).strip() for s in raw_ips if s is not None and str(s).strip()]
    else:
        return []
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item.startswith("::ffff:"):
            item = item[7:]
        try:
            addr = ipaddress.ip_address(item)
        except ValueError:
            continue
        if not isinstance(addr, ipaddress.IPv4Address):
            continue
        if not _is_lan_ipv4(addr, allow_loopback=allow_loopback):
            continue
        norm = str(addr)
        if norm not in seen:
            seen.add(norm)
            result.append(norm)
            if len(result) >= max_items:
                break
    return result


def _sanitize_direct_urls(raw_urls: Any, allow_loopback: bool = False, max_items: int = 8) -> list[str]:
    if not isinstance(raw_urls, (list, tuple)):
        return []
    result: list[str] = []
    seen: set[str] = set()
    for item in raw_urls:
        raw = str(item or "").strip().rstrip("/")
        if not raw:
            continue
        try:
            parsed = urlparse(raw)
        except Exception:
            continue
        if parsed.scheme not in ("http", "https"):
            continue
        host = (parsed.hostname or "").strip()
        port = parsed.port
        if not host or port is None or port < 1 or port > 65535:
            continue
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            continue
        if not isinstance(addr, ipaddress.IPv4Address):
            continue
        if not _is_lan_ipv4(addr, allow_loopback=allow_loopback):
            continue
        norm = f"{parsed.scheme}://{addr}:{port}"
        if norm not in seen:
            seen.add(norm)
            result.append(norm)
            if len(result) >= max_items:
                break
    return result


def _normalize_remote_ip(ip_str: str) -> str:
    raw = (ip_str or "").strip()
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return raw


def _is_same_network(
    bridge_remote_ip: str,
    bridge_lan_ips: list[str],
    agent_remote_ip: str,
    agent_lan_ips: list[str],
    extra_subnets: list[str] | None = None,
) -> tuple[bool, str]:
    b_rem = _normalize_remote_ip(bridge_remote_ip)
    a_rem = _normalize_remote_ip(agent_remote_ip)
    if b_rem and a_rem and b_rem == a_rem:
        if _is_loopback_ip(b_rem):
            return True, "local_loopback"
        return True, "same_public_ip"

    b_addrs: list[ipaddress.IPv4Address] = []
    for ip_s in bridge_lan_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_s)
            if isinstance(ip_obj, ipaddress.IPv4Address) and not ip_obj.is_loopback:
                b_addrs.append(ip_obj)
        except ValueError:
            continue

    a_addrs: list[ipaddress.IPv4Address] = []
    for ip_s in agent_lan_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_s)
            if isinstance(ip_obj, ipaddress.IPv4Address) and not ip_obj.is_loopback:
                a_addrs.append(ip_obj)
        except ValueError:
            continue

    for b_ip in b_addrs:
        b_net24 = ipaddress.IPv4Network(f"{b_ip}/24", strict=False)
        for a_ip in a_addrs:
            if a_ip in b_net24:
                return True, "same_lan_subnet"

    if extra_subnets:
        for cidr in extra_subnets:
            raw_cidr = str(cidr or "").strip()
            if not raw_cidr:
                continue
            try:
                net = ipaddress.ip_network(raw_cidr, strict=False)
            except ValueError:
                continue
            if not isinstance(net, ipaddress.IPv4Network):
                continue
            if any(b_ip in net for b_ip in b_addrs) and any(a_ip in net for a_ip in a_addrs):
                return True, "configured_subnet"

    return False, "different_network"


def _sort_direct_urls_for_agent(direct_urls: list[str], agent_lan_ips: list[str]) -> list[str]:
    agent_addrs: list[ipaddress.IPv4Address] = []
    for ip_s in agent_lan_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_s)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                agent_addrs.append(ip_obj)
        except ValueError:
            continue
    if not agent_addrs:
        return list(direct_urls)

    def _score(url_str: str) -> tuple[int, int]:
        try:
            host = urlparse(url_str).hostname or ""
            addr = ipaddress.ip_address(host)
            if not isinstance(addr, ipaddress.IPv4Address):
                return (3, 0)
            for a_ip in agent_addrs:
                if addr in ipaddress.IPv4Network(f"{a_ip}/24", strict=False):
                    return (0, 0)
            for a_ip in agent_addrs:
                if addr in ipaddress.IPv4Network(f"{a_ip}/16", strict=False):
                    return (1, 0)
            return (2, 0)
        except ValueError:
            return (3, 0)

    indexed = list(enumerate(direct_urls))
    indexed.sort(key=lambda item: (_score(item[1])[0], item[0]))
    return [u for _, u in indexed]


class AgentRecord:
    """In-memory state for a connected remote target agent."""

    def __init__(
        self,
        agent_id: str,
        name: str,
        agent_token: str,
        hostname: str,
        os_info: str,
        arch: str,
        runtime: str,
        cwd: str,
        user: str,
        remote_ip: str,
        idle_minutes: int,
        agent_token_hash: str = "",
        join_code: str = "",
        join_key_hash: str = "",
        persistent: bool = False,
        registered_at: float | None = None,
        last_poll_at: float | None = None,
        last_seen_at: float | None = None,
        last_task_at: float | None = None,
        lan_ips: list[str] | None = None,
        direct_capable: bool = False,
    ) -> None:
        self.agent_id = agent_id
        self.name = name
        self.agent_token = agent_token
        self.agent_token_hash = (agent_token_hash or "").strip() or (
            _hash_session_token(agent_token) if agent_token else ""
        )
        self.hostname = hostname
        self.os_info = os_info
        self.arch = arch
        self.runtime = runtime
        self.cwd = cwd
        self.user = user
        self.remote_ip = remote_ip
        self.lan_ips = _sanitize_lan_ips(lan_ips or [], allow_loopback=_is_loopback_ip(remote_ip))
        self.direct_capable = bool(direct_capable)
        self.idle_minutes = idle_minutes
        self.join_code = (join_code or "").strip()
        self.join_key_hash = (join_key_hash or "").strip()
        self.persistent = bool(persistent)
        now = time.time()
        self.registered_at = now if registered_at is None else float(registered_at)
        self.last_poll_at = now if last_poll_at is None else float(last_poll_at)
        if last_seen_at is not None:
            self.last_seen_at = float(last_seen_at)
        elif self.last_poll_at > 0:
            self.last_seen_at = self.last_poll_at
        else:
            self.last_seen_at = self.registered_at
        self.last_persisted_seen_at = self.last_seen_at
        self.last_task_at = now if last_task_at is None else float(last_task_at)
        self.disconnected = False
        self.task_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self.pending_tasks: dict[str, tuple[threading.Event, dict[str, Any]]] = {}

    def is_online(self, offline_after: int) -> bool:
        if self.disconnected or self.last_poll_at <= 0:
            return False
        return (time.time() - self.last_poll_at) <= offline_after

    def to_summary(self, offline_after: int) -> dict[str, Any]:
        online = self.is_online(offline_after)
        now = time.time()
        if int(self.idle_minutes) <= 0:
            idle_remaining: int | None = None
            idle_expires_at: float | None = None
        else:
            idle_total_sec = max(60, int(self.idle_minutes) * 60)
            idle_remaining = int(max(0, idle_total_sec - max(0.0, now - self.last_task_at))) if online else 0
            idle_expires_at = (self.last_task_at + idle_total_sec) if online else None
        seen_ref = self.last_poll_at if self.last_poll_at > 0 else self.last_seen_at
        return {
            "name": self.name,
            "agent_id": self.agent_id,
            "status": "online" if online else "offline",
            "persistent": self.persistent,
            "hostname": self.hostname,
            "os": self.os_info,
            "arch": self.arch,
            "runtime": self.runtime,
            "user": self.user,
            "cwd": self.cwd,
            "remote_ip": self.remote_ip,
            "lan_ips": list(self.lan_ips),
            "direct_capable": self.direct_capable,
            "idle_minutes": self.idle_minutes,
            "idle_remaining_seconds": idle_remaining,
            "idle_expires_at": idle_expires_at,
            "last_task_seconds_ago": int(max(0, now - self.last_task_at)),
            "registered_seconds_ago": int(max(0, now - self.registered_at)),
            "last_seen_seconds_ago": int(max(0, now - seen_ref)),
        }


class HubState:
    """Thread-safe coordinator for join codes, agents, tasks, and MCP sessions."""

    def __init__(
        self,
        token: str,
        public_url: str = "",
        readonly: bool = True,
        static_join_key: str = "",
        offline_after: int = 45,
        github_repo: str = DEFAULT_GITHUB_REPO,
        github_token: str = "",
        github_api_base: str = "",
        install_dir: Path | None = None,
        tls_enabled: bool = False,
        tunnel_manager: CloudflareTunnelManager | None = None,
        codes_file: Path | str | None = None,
        agents_file: Path | str | None = None,
        profiles_file: Path | str | None = None,
        admin_password: str = "",
        auth_file: Path | str | None = None,
    ) -> None:
        self.token = token
        self.public_url = public_url.rstrip("/")
        self.tunnel_public_url = ""
        self.tunnel_manager = tunnel_manager
        self.lock = threading.RLock()
        self.update_lock = threading.Lock()
        self._readonly = bool(readonly)
        self.tls_enabled = bool(tls_enabled)
        self.readwrite_expires_at: float | None = None
        self.mode_updated_at = time.time()
        self.static_join_key = static_join_key.strip()
        self.offline_after = offline_after
        self.github_repo = (github_repo or DEFAULT_GITHUB_REPO).strip()
        self.github_token = (github_token or "").strip()
        self.github_api_base = (github_api_base or "").strip()
        self.install_dir = (install_dir or BASE_DIR).resolve()
        self.codes_file: Path | None = Path(codes_file).resolve() if codes_file else None
        self.agents_file: Path | None = Path(agents_file).resolve() if agents_file else None
        self.profiles_file: Path | None = Path(profiles_file).resolve() if profiles_file else None
        self.auth_file: Path | None = Path(auth_file).resolve() if auth_file else None
        self._env_admin_password: str = (admin_password or "").strip()
        self._custom_password_record: dict[str, Any] | None = None
        self._custom_password_disabled: bool = False
        self.admin_sessions: dict[str, dict[str, Any]] = {}
        self._login_failures: dict[str, dict[str, Any]] = {}
        self.started_at = time.time()
        self.join_codes: dict[str, dict[str, Any]] = {}
        self.host_aliases: dict[str, str] = {}
        self.target_profiles: dict[str, dict[str, Any]] = {}
        self.target_logs: dict[str, deque[dict[str, Any]]] = {}
        self.session_read_profiles: dict[str, set[str]] = {}
        self.session_profile_hinted: dict[str, set[str]] = {}
        self.agents: dict[str, AgentRecord] = {}
        self.mcp_sessions: dict[str, dict[str, Any]] = {}
        self.sse_sessions: dict[str, queue.Queue[tuple[str, str]]] = {}
        self.staging_dir = Path(tempfile.mkdtemp(prefix="ops-hub-staging-"))
        self.staged_files: dict[str, dict[str, Any]] = {}
        self.upload_grants: dict[str, dict[str, Any]] = {}
        self._load_persisted_codes()
        self._load_persisted_agents()
        self._load_persisted_profiles()
        self._load_persisted_auth()

    def set_tunnel_public_url(self, url: str) -> None:
        with self.lock:
            self.tunnel_public_url = (url or "").strip().rstrip("/")

    def get_effective_public_url(self) -> str:
        with self.lock:
            if self.public_url:
                return self.public_url
            if self.tunnel_public_url:
                return self.tunnel_public_url
            if self.tunnel_manager is not None:
                st = self.tunnel_manager.get_status(include_logs=False)
                if st.get("public_url"):
                    return str(st["public_url"]).rstrip("/")
            return ""

    def get_tunnel_status(self, include_logs: bool = False) -> dict[str, Any]:
        mgr = self.tunnel_manager
        if mgr is None:
            res: dict[str, Any] = {
                "enabled": False,
                "mode": "off",
                "status": "disabled",
                "public_url": self.public_url,
                "origin_url": "",
                "protocol": "auto",
                "active_protocol": "",
                "edge_ip_version": "auto",
                "tunnel_id": "",
                "binary": "",
                "pid": None,
                "active_connections": 0,
                "edge_locations": [],
                "restart_count": 0,
                "uptime_seconds": 0,
                "connected_at": None,
                "last_error": "",
                "last_exit_code": None,
            }
            if include_logs:
                res["logs"] = []
            return res
        st = mgr.get_status(include_logs=include_logs)
        if not st.get("public_url") and self.public_url:
            st["public_url"] = self.public_url
        return st

    def reconnect_tunnel(self) -> dict[str, Any]:
        mgr = self.tunnel_manager
        if mgr is None:
            return {"ok": False, "error": "Cloudflare Tunnel is not enabled"}
        st = mgr.reconnect()
        return {"ok": True, "tunnel": st}

    def _sync_mode_locked(self, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        if not self._readonly and self.readwrite_expires_at is not None and ts >= self.readwrite_expires_at:
            self._readonly = True
            self.readwrite_expires_at = None
            self.mode_updated_at = ts

    @property
    def readonly(self) -> bool:
        with self.lock:
            self._sync_mode_locked()
            return self._readonly

    @readonly.setter
    def readonly(self, value: bool) -> None:
        with self.lock:
            self._readonly = bool(value)
            if self._readonly:
                self.readwrite_expires_at = None
            self.mode_updated_at = time.time()

    def get_mode_status(self) -> dict[str, Any]:
        now = time.time()
        with self.lock:
            self._sync_mode_locked(now)
            rem = 0
            if not self._readonly and self.readwrite_expires_at is not None:
                rem = int(max(0, self.readwrite_expires_at - now))
            return {
                "readonly": self._readonly,
                "mode": "readonly" if self._readonly else "readwrite",
                "readwrite_expires_at": self.readwrite_expires_at,
                "readwrite_remaining_seconds": rem,
                "mode_updated_at": self.mode_updated_at,
            }

    def set_mode(self, readonly: bool, duration_minutes: int | None = None) -> dict[str, Any]:
        now = time.time()
        with self.lock:
            if readonly:
                self._readonly = True
                self.readwrite_expires_at = None
            else:
                self._readonly = False
                if duration_minutes is not None and int(duration_minutes) > 0:
                    mins = max(1, min(1440, int(duration_minutes)))
                    self.readwrite_expires_at = now + mins * 60
                else:
                    self.readwrite_expires_at = None
            self.mode_updated_at = now
            return {"ok": True, **self.get_mode_status()}

    @staticmethod
    def _is_persisted_code(meta: dict[str, Any]) -> bool:
        return meta.get("expires_at") is None or bool(meta.get("permanent", False))

    def _load_persisted_codes(self) -> None:
        if self.codes_file is None or not self.codes_file.is_file():
            return
        try:
            raw = json.loads(self.codes_file.read_text(encoding="utf-8"))
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Warning: failed to load persisted codes from {self.codes_file}: {exc}\n")
            return
        items = raw.get("codes") if isinstance(raw, dict) else raw
        raw_aliases = raw.get("host_aliases") if isinstance(raw, dict) else None
        now = time.time()
        with self.lock:
            if isinstance(raw_aliases, dict):
                for host_key, alias_val in raw_aliases.items():
                    hk = str(host_key or "").strip()
                    av = SAFE_NAME_RE.sub("-", str(alias_val or "").strip()).strip("-.")[:64]
                    if hk and av:
                        self.host_aliases[hk] = av
            if not isinstance(items, list):
                return
            for item in items:
                if not isinstance(item, dict):
                    continue
                code = str(item.get("code") or "").strip()
                if not code:
                    continue
                expires_raw = item.get("expires_at")
                expires_at = float(expires_raw) if expires_raw is not None else None
                ttl_val = max(0, min(1440, int(item.get("ttl_minutes", 0 if expires_at is None else 10))))
                idle_val = max(0, min(1440, int(item.get("idle_minutes", 0))))
                max_uses_val = max(0, min(100, int(item.get("max_uses", 0))))
                uses_val = max(0, int(item.get("uses", 0)))
                revoked = bool(item.get("revoked", False))
                revoked_raw = item.get("revoked_at")
                revoked_at = float(revoked_raw) if revoked_raw is not None else None
                created_at = float(item.get("created_at") or now)
                reg_targets = item.get("registered_targets")
                if not isinstance(reg_targets, list):
                    reg_targets = []
                last_renewed_raw = item.get("last_renewed_at")
                self.join_codes[code] = {
                    "code": code,
                    "permanent": bool(item.get("permanent", False)) or (ttl_val == 0 and idle_val == 0 and max_uses_val == 0),
                    "created_at": created_at,
                    "expires_at": expires_at,
                    "ttl_minutes": ttl_val,
                    "max_uses": max_uses_val,
                    "uses": uses_val,
                    "name_override": str(item.get("name_override") or "").strip(),
                    "idle_minutes": idle_val,
                    "revoked": revoked,
                    "revoked_at": revoked_at,
                    "renew_count": max(0, int(item.get("renew_count", 0))),
                    "last_renewed_at": float(last_renewed_raw) if last_renewed_raw is not None else None,
                    "registered_targets": [t for t in reg_targets if isinstance(t, dict)][-100:],
                }
            self.cleanup_expired_codes()

    def _save_persisted_codes_locked(self) -> None:
        if self.codes_file is None:
            return
        persisted = [
            meta
            for meta in self.join_codes.values()
            if self._is_persisted_code(meta)
        ]
        payload = json.dumps(
            {"version": 1, "codes": persisted, "host_aliases": self.host_aliases},
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8")
        try:
            self.codes_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.codes_file.with_name(f".{self.codes_file.name}.tmp.{os.getpid()}.{threading.get_ident()}")
            tmp_path.write_bytes(payload)
            if os.name != "nt":
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
            os.replace(tmp_path, self.codes_file)
        except OSError as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Warning: failed to persist join codes to {self.codes_file}: {exc}\n")

    def _is_persisted_agent_allowed_locked(
        self,
        join_code: str,
        join_key_hash: str,
    ) -> bool:
        if join_code == STATIC_JOIN_KEY_MARKER:
            if not self.static_join_key or not join_key_hash:
                return False
            expected_hash = _hash_session_token(self.static_join_key)
            return hmac.compare_digest(expected_hash, join_key_hash)
        if not join_code:
            return False
        meta = self.join_codes.get(join_code)
        if meta is not None:
            if bool(meta.get("revoked", False)):
                return False
            return self._is_persisted_code(meta)
        return True

    def _load_persisted_agents(self) -> None:
        if self.agents_file is None or not self.agents_file.is_file():
            return
        try:
            raw = json.loads(self.agents_file.read_text(encoding="utf-8"))
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Warning: failed to load persisted agents from {self.agents_file}: {exc}\n")
            return
        items = raw.get("agents") if isinstance(raw, dict) else raw
        if not isinstance(items, list):
            return
        now = time.time()
        pruned = False
        loaded: list[AgentRecord] = []
        seen_ids: set[str] = set()
        with self.lock:
            for item in items:
                if not isinstance(item, dict):
                    pruned = True
                    continue
                agent_id = str(item.get("agent_id") or "").strip()
                token_hash = str(item.get("agent_token_hash") or "").strip().lower()
                if not agent_id or agent_id in seen_ids or len(token_hash) != 64:
                    pruned = True
                    continue
                try:
                    bytes.fromhex(token_hash)
                except ValueError:
                    pruned = True
                    continue
                try:
                    idle_val = int(item.get("idle_minutes", 0))
                except (TypeError, ValueError):
                    idle_val = -1
                if idle_val != 0:
                    pruned = True
                    continue
                join_code = str(item.get("join_code") or "").strip()
                join_key_hash = str(item.get("join_key_hash") or "").strip().lower()
                if not self._is_persisted_agent_allowed_locked(join_code, join_key_hash):
                    pruned = True
                    continue
                try:
                    reg_at = float(item.get("registered_at") or now)
                    seen_at = float(item.get("last_seen_at") or reg_at)
                    task_at = float(item.get("last_task_at") or seen_at)
                except (TypeError, ValueError):
                    pruned = True
                    continue
                if (now - seen_at) > PERSISTED_AGENT_MAX_OFFLINE_SECONDS:
                    pruned = True
                    continue
                name = str(item.get("name") or "").strip() or normalize_target_name(str(item.get("hostname") or ""), "")
                rec = AgentRecord(
                    agent_id=agent_id,
                    name=name,
                    agent_token="",
                    agent_token_hash=token_hash,
                    hostname=str(item.get("hostname") or "unknown"),
                    os_info=str(item.get("os") or "unknown"),
                    arch=str(item.get("arch") or "unknown"),
                    runtime=str(item.get("runtime") or "unknown"),
                    cwd=str(item.get("cwd") or "/"),
                    user=str(item.get("user") or "unknown"),
                    remote_ip=str(item.get("remote_ip") or ""),
                    idle_minutes=0,
                    join_code=join_code,
                    join_key_hash=join_key_hash,
                    persistent=True,
                    registered_at=reg_at,
                    last_poll_at=0.0,
                    last_seen_at=seen_at,
                    last_task_at=task_at,
                    lan_ips=item.get("lan_ips") if isinstance(item.get("lan_ips"), list) else [],
                    direct_capable=bool(item.get("direct_capable", False)),
                )
                seen_ids.add(agent_id)
                loaded.append(rec)

            if len(loaded) > MAX_PERSISTED_AGENTS:
                loaded.sort(key=lambda a: a.last_seen_at, reverse=True)
                loaded = loaded[:MAX_PERSISTED_AGENTS]
                pruned = True

            for rec in loaded:
                self.agents[rec.agent_id] = rec

            if pruned:
                self._save_persisted_agents_locked()

    def _save_persisted_agents_locked(self) -> None:
        if self.agents_file is None:
            return
        now = time.time()
        persisted_records = [
            ag
            for ag in self.agents.values()
            if ag.persistent
            and not ag.disconnected
            and bool(ag.agent_token_hash)
            and int(ag.idle_minutes) == 0
            and (now - ag.last_seen_at) <= PERSISTED_AGENT_MAX_OFFLINE_SECONDS
        ]
        if len(persisted_records) > MAX_PERSISTED_AGENTS:
            persisted_records.sort(key=lambda a: a.last_seen_at, reverse=True)
            persisted_records = persisted_records[:MAX_PERSISTED_AGENTS]
        serialized = [
            {
                "agent_id": ag.agent_id,
                "name": ag.name,
                "agent_token_hash": ag.agent_token_hash,
                "hostname": ag.hostname,
                "os": ag.os_info,
                "arch": ag.arch,
                "runtime": ag.runtime,
                "cwd": ag.cwd,
                "user": ag.user,
                "remote_ip": ag.remote_ip,
                "lan_ips": list(ag.lan_ips),
                "direct_capable": ag.direct_capable,
                "idle_minutes": ag.idle_minutes,
                "join_code": ag.join_code,
                "join_key_hash": ag.join_key_hash,
                "registered_at": ag.registered_at,
                "last_seen_at": ag.last_seen_at,
                "last_task_at": ag.last_task_at,
            }
            for ag in persisted_records
        ]
        payload = json.dumps(
            {"version": 1, "agents": serialized},
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8")
        try:
            self.agents_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.agents_file.with_name(f".{self.agents_file.name}.tmp.{os.getpid()}.{threading.get_ident()}")
            tmp_path.write_bytes(payload)
            if os.name != "nt":
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
            os.replace(tmp_path, self.agents_file)
        except OSError as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Warning: failed to persist agents to {self.agents_file}: {exc}\n")

    def _load_persisted_profiles(self) -> None:
        if self.profiles_file is None or not self.profiles_file.is_file():
            return
        try:
            raw = json.loads(self.profiles_file.read_text(encoding="utf-8"))
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Warning: failed to load persisted profiles from {self.profiles_file}: {exc}\n")
            return
        items = raw.get("profiles") if isinstance(raw, dict) else None
        if not isinstance(items, dict):
            return
        now = time.time()
        with self.lock:
            for raw_key, entry in items.items():
                hk = str(raw_key or "").strip()
                if not hk or not isinstance(entry, dict):
                    continue
                data_obj = entry.get("data")
                if not isinstance(data_obj, dict) or not data_obj:
                    continue
                if _validate_profile_data(data_obj) is not None:
                    continue
                names = entry.get("target_names")
                clean_names = [str(x).strip() for x in names if str(x).strip()][-20:] if isinstance(names, list) else []
                self.target_profiles[hk] = {
                    "host_key": hk,
                    "hostname": str(entry.get("hostname") or "").strip(),
                    "target_names": clean_names,
                    "os": str(entry.get("os") or "").strip(),
                    "data": data_obj,
                    "created_at": float(entry.get("created_at") or now),
                    "updated_at": float(entry.get("updated_at") or now),
                    "updated_by": str(entry.get("updated_by") or "mcp").strip() or "mcp",
                }
                if len(self.target_profiles) >= MAX_PROFILES_COUNT:
                    break

    def _save_persisted_profiles_locked(self) -> None:
        if self.profiles_file is None:
            return
        payload = json.dumps(
            {"version": 1, "profiles": self.target_profiles},
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8")
        try:
            self.profiles_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.profiles_file.with_name(f".{self.profiles_file.name}.tmp.{os.getpid()}.{threading.get_ident()}")
            tmp_path.write_bytes(payload)
            if os.name != "nt":
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
            os.replace(tmp_path, self.profiles_file)
        except OSError as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Warning: failed to persist target profiles to {self.profiles_file}: {exc}\n")

    def _load_persisted_auth(self) -> None:
        if self.auth_file is None or not self.auth_file.is_file():
            return
        try:
            raw = json.loads(self.auth_file.read_text(encoding="utf-8"))
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Warning: failed to load persisted auth config from {self.auth_file}: {exc}\n")
            return
        if not isinstance(raw, dict):
            return
        now = time.time()
        with self.lock:
            pw_rec = raw.get("password")
            if isinstance(pw_rec, dict) and pw_rec.get("algo") == "pbkdf2_sha256" and pw_rec.get("salt") and pw_rec.get("hash"):
                try:
                    iters = int(pw_rec.get("iterations") or 0)
                    bytes.fromhex(str(pw_rec["salt"]))
                    bytes.fromhex(str(pw_rec["hash"]))
                    if iters >= 10_000:
                        self._custom_password_record = {
                            "algo": "pbkdf2_sha256",
                            "iterations": iters,
                            "salt": str(pw_rec["salt"]),
                            "hash": str(pw_rec["hash"]),
                            "updated_at": float(pw_rec.get("updated_at") or now),
                        }
                except (TypeError, ValueError):
                    pass
            self._custom_password_disabled = bool(raw.get("password_disabled", False)) and self._custom_password_record is None

            raw_sessions = raw.get("sessions")
            if isinstance(raw_sessions, dict):
                for shash, smeta in raw_sessions.items():
                    if not isinstance(shash, str) or len(shash) != 64 or not isinstance(smeta, dict):
                        continue
                    try:
                        exp = float(smeta.get("expires_at") or 0)
                    except (TypeError, ValueError):
                        continue
                    if exp <= now:
                        continue
                    am = str(smeta.get("auth_method") or "password").strip().lower()
                    if am not in ("password", "token"):
                        am = "password"
                    self.admin_sessions[shash] = {
                        "auth_method": am,
                        "created_at": float(smeta.get("created_at") or now),
                        "last_used_at": float(smeta.get("last_used_at") or now),
                        "expires_at": exp,
                    }
                    if len(self.admin_sessions) >= ADMIN_SESSION_MAX_COUNT:
                        break

    def _save_persisted_auth_locked(self) -> None:
        if self.auth_file is None:
            return
        self._cleanup_expired_admin_sessions_locked()
        payload = json.dumps(
            {
                "version": 1,
                "password": self._custom_password_record,
                "password_disabled": bool(self._custom_password_disabled),
                "sessions": self.admin_sessions,
            },
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8")
        try:
            self.auth_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.auth_file.with_name(f".{self.auth_file.name}.tmp.{os.getpid()}.{threading.get_ident()}")
            tmp_path.write_bytes(payload)
            if os.name != "nt":
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
            os.replace(tmp_path, self.auth_file)
        except OSError as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Warning: failed to persist auth config to {self.auth_file}: {exc}\n")

    def _cleanup_expired_admin_sessions_locked(self, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        expired = [k for k, v in self.admin_sessions.items() if float(v.get("expires_at") or 0) <= ts]
        for k in expired:
            self.admin_sessions.pop(k, None)
        return len(expired)

    def _password_source_locked(self) -> str:
        if self._custom_password_record is not None:
            return "custom"
        if not self._custom_password_disabled and bool(self._env_admin_password):
            return "env"
        return "none"

    def _verify_admin_password_locked(self, password: str) -> bool:
        if not password:
            return False
        if self._custom_password_record is not None:
            return _verify_admin_password_record(password, self._custom_password_record)
        if not self._custom_password_disabled and self._env_admin_password:
            return hmac.compare_digest(password, self._env_admin_password)
        return False

    def _issue_admin_session_locked(self, auth_method: str, now: float | None = None) -> tuple[str, str, float]:
        ts = time.time() if now is None else now
        self._cleanup_expired_admin_sessions_locked(ts)
        while len(self.admin_sessions) >= ADMIN_SESSION_MAX_COUNT:
            oldest_k = min(
                self.admin_sessions.items(),
                key=lambda kv: float(kv[1].get("last_used_at") or kv[1].get("created_at") or 0.0),
            )[0]
            self.admin_sessions.pop(oldest_k, None)
        raw_token = f"{ADMIN_SESSION_PREFIX}{secrets.token_urlsafe(32)}"
        sess_hash = _hash_session_token(raw_token)
        exp = ts + ADMIN_SESSION_TTL_SECONDS
        self.admin_sessions[sess_hash] = {
            "auth_method": "token" if auth_method == "token" else "password",
            "created_at": ts,
            "last_used_at": ts,
            "expires_at": exp,
        }
        return raw_token, sess_hash, exp

    def get_public_auth_status(self) -> dict[str, Any]:
        with self.lock:
            src = self._password_source_locked()
            return {
                "ok": True,
                "password_enabled": src != "none",
                "token_enabled": True,
                "password_source": src,
            }

    def get_admin_auth_config(self, auth_info: dict[str, Any] | None = None) -> dict[str, Any]:
        with self.lock:
            self._cleanup_expired_admin_sessions_locked()
            src = self._password_source_locked()
            updated_at = (
                self._custom_password_record.get("updated_at")
                if self._custom_password_record is not None
                else None
            )
            res: dict[str, Any] = {
                "ok": True,
                "password_enabled": src != "none",
                "password_source": src,
                "password_updated_at": updated_at,
                "active_sessions": len(self.admin_sessions),
                "persisted": self.auth_file is not None,
                "min_password_length": ADMIN_PASSWORD_MIN_LEN,
            }
            if auth_info:
                res["auth_method"] = auth_info.get("auth_method", "token")
                res["via_session"] = bool(auth_info.get("via_session", False))
            return res

    def authenticate_admin_credential(self, credential: str, allow_session: bool = True) -> dict[str, Any] | None:
        tok = (credential or "").strip()
        if not tok:
            return None
        if hmac.compare_digest(tok, self.token):
            return {
                "ok": True,
                "auth_method": "token",
                "via_session": False,
                "session_hash": "",
            }
        if not allow_session or not tok.startswith(ADMIN_SESSION_PREFIX):
            return None
        now = time.time()
        sess_hash = _hash_session_token(tok)
        with self.lock:
            self._cleanup_expired_admin_sessions_locked(now)
            meta = self.admin_sessions.get(sess_hash)
            if meta is None:
                return None
            prev_last = float(meta.get("last_used_at") or 0.0)
            meta["last_used_at"] = now
            # Sliding renewal (persist at most once per hour to avoid disk churn)
            if now - prev_last >= 3600:
                meta["expires_at"] = now + ADMIN_SESSION_TTL_SECONDS
                self._save_persisted_auth_locked()
            return {
                "ok": True,
                "auth_method": str(meta.get("auth_method") or "password"),
                "via_session": True,
                "session_hash": sess_hash,
            }

    def login_admin(
        self,
        mode: str = "",
        password: str = "",
        token: str = "",
        client_ip: str = "",
    ) -> tuple[int, dict[str, Any]]:
        norm_mode = (mode or "").strip().lower()
        if not norm_mode:
            if token and not password:
                norm_mode = "token"
            elif password:
                norm_mode = "password"
            else:
                norm_mode = "password"
        if norm_mode not in ("password", "token"):
            return 400, {"ok": False, "error": "mode must be 'password' or 'token'"}

        now = time.time()
        ip_key = (client_ip or "unknown").strip() or "unknown"
        with self.lock:
            fail_entry = self._login_failures.get(ip_key)
            if fail_entry:
                lock_until = float(fail_entry.get("locked_until") or 0.0)
                if lock_until > now:
                    retry_after = max(1, int(lock_until - now))
                    return 429, {
                        "ok": False,
                        "error": f"too many failed login attempts, retry in {retry_after}s",
                        "retry_after": retry_after,
                    }
                if lock_until and lock_until <= now:
                    self._login_failures.pop(ip_key, None)

            if norm_mode == "password":
                if self._password_source_locked() == "none":
                    return 400, {
                        "ok": False,
                        "error": "管理密码尚未配置，请先切换为 MCP_HUB_TOKEN 登录后在「安全设置」中配置管理密码",
                    }
                if not password or not self._verify_admin_password_locked(password):
                    cnt = int((self._login_failures.get(ip_key) or {}).get("count") or 0) + 1
                    locked_until = now + LOGIN_LOCKOUT_SECONDS if cnt >= LOGIN_MAX_FAILURES else 0.0
                    self._login_failures[ip_key] = {"count": cnt, "locked_until": locked_until}
                    return 401, {"ok": False, "error": "管理密码错误"}
                self._login_failures.pop(ip_key, None)
                raw_sess, _, exp = self._issue_admin_session_locked("password", now)
                self._save_persisted_auth_locked()
                return 200, {
                    "ok": True,
                    "auth_method": "password",
                    "access_token": raw_sess,
                    "expires_at": exp,
                    "password_enabled": True,
                }

            # mode == "token"
            cand_tok = (token or "").strip()
            if not cand_tok or not hmac.compare_digest(cand_tok, self.token):
                cnt = int((self._login_failures.get(ip_key) or {}).get("count") or 0) + 1
                locked_until = now + LOGIN_LOCKOUT_SECONDS if cnt >= LOGIN_MAX_FAILURES else 0.0
                self._login_failures[ip_key] = {"count": cnt, "locked_until": locked_until}
                return 401, {"ok": False, "error": "MCP_HUB_TOKEN 无效"}
            self._login_failures.pop(ip_key, None)
            raw_sess, _, exp = self._issue_admin_session_locked("token", now)
            self._save_persisted_auth_locked()
            return 200, {
                "ok": True,
                "auth_method": "token",
                "access_token": raw_sess,
                "expires_at": exp,
                "password_enabled": self._password_source_locked() != "none",
            }

    def logout_admin_session(self, session_hash: str) -> dict[str, Any]:
        if not session_hash:
            return {"ok": True, "revoked": False}
        with self.lock:
            existed = self.admin_sessions.pop(session_hash, None) is not None
            if existed:
                self._save_persisted_auth_locked()
            return {"ok": True, "revoked": existed}

    def revoke_other_admin_sessions(self, keep_session_hash: str = "") -> dict[str, Any]:
        with self.lock:
            to_remove = [k for k in self.admin_sessions.keys() if k != keep_session_hash]
            for k in to_remove:
                self.admin_sessions.pop(k, None)
            if to_remove:
                self._save_persisted_auth_locked()
            return {
                "ok": True,
                "revoked_count": len(to_remove),
                "active_sessions": len(self.admin_sessions),
            }

    def set_admin_password(
        self,
        new_password: str,
        current_password: str = "",
        auth_info: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        pw = str(new_password or "")
        if not pw or not pw.strip():
            return 400, {"ok": False, "error": "新管理密码不能为空"}
        if len(pw) < ADMIN_PASSWORD_MIN_LEN:
            return 400, {"ok": False, "error": f"新管理密码长度不能少于 {ADMIN_PASSWORD_MIN_LEN} 位"}
        if len(pw) > ADMIN_PASSWORD_MAX_LEN:
            return 400, {"ok": False, "error": f"新管理密码长度不能超过 {ADMIN_PASSWORD_MAX_LEN} 位"}

        auth_method = (auth_info or {}).get("auth_method", "token")
        via_session = bool((auth_info or {}).get("via_session", False))
        bypass_current = auth_method == "token"

        now = time.time()
        with self.lock:
            has_existing = self._password_source_locked() != "none"
            if has_existing and not bypass_current:
                if not current_password or not self._verify_admin_password_locked(current_password):
                    return 400, {"ok": False, "error": "当前管理密码不正确"}

            self._custom_password_record = _hash_admin_password(pw)
            self._custom_password_disabled = False

            # Rotate all existing sessions; issue a fresh session for current web user so they stay logged in
            revoked_sessions = len(self.admin_sessions)
            self.admin_sessions.clear()
            new_access_token = ""
            new_expires_at = None
            new_session_hash = ""
            if via_session:
                new_access_token, new_session_hash, new_expires_at = self._issue_admin_session_locked(auth_method, now)
                revoked_sessions = max(0, revoked_sessions - 1)
            self._save_persisted_auth_locked()

            updated_auth_info = {
                "auth_method": auth_method,
                "via_session": via_session,
                "session_hash": new_session_hash,
            }
            resp = {
                **self.get_admin_auth_config(updated_auth_info),
                "revoked_other_sessions": revoked_sessions,
            }
            if new_access_token:
                resp["access_token"] = new_access_token
                resp["expires_at"] = new_expires_at
            return 200, resp

    def clear_admin_password(
        self,
        current_password: str = "",
        auth_info: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        auth_method = (auth_info or {}).get("auth_method", "token")
        via_session = bool((auth_info or {}).get("via_session", False))
        cur_hash = str((auth_info or {}).get("session_hash") or "")
        bypass_current = auth_method == "token"

        with self.lock:
            has_existing = self._password_source_locked() != "none"
            if has_existing and not bypass_current:
                if not current_password or not self._verify_admin_password_locked(current_password):
                    return 400, {"ok": False, "error": "当前管理密码不正确"}

            self._custom_password_record = None
            self._custom_password_disabled = bool(self._env_admin_password)

            # Revoke all password-based web sessions
            pw_hashes = [k for k, v in self.admin_sessions.items() if v.get("auth_method") == "password"]
            for k in pw_hashes:
                self.admin_sessions.pop(k, None)
            cleared_current = via_session and (cur_hash in pw_hashes)
            self._save_persisted_auth_locked()
            return 200, {
                **self.get_admin_auth_config(auth_info),
                "revoked_password_sessions": len(pw_hashes),
                "cleared_current_session": cleared_current,
            }

    def _resolve_target_any_locked(
        self,
        target: str,
    ) -> tuple[AgentRecord | None, str, str, str | None]:
        """Resolve online agent, offline agent, or persisted profile/log host_key."""
        key = (target or "").strip()
        if not key:
            return None, "", "", "target is required"

        # 1) Online agent resolution (exact agent_id, name, unique IP)
        ag, _ = self._resolve_target_locked(key)
        if ag is not None:
            hk = compute_profile_key(ag.hostname, ag.name)
            return ag, hk, ag.name, None

        # 2) Offline agent resolution (agent_id, name, hostname, unique IP)
        if key in self.agents:
            off_ag = self.agents[key]
            return off_ag, compute_profile_key(off_ag.hostname, off_ag.name), off_ag.name, None

        name_matches = [a for a in self.agents.values() if a.name == key]
        if name_matches:
            name_matches.sort(key=lambda a: a.registered_at, reverse=True)
            off_ag = name_matches[0]
            return off_ag, compute_profile_key(off_ag.hostname, off_ag.name), off_ag.name, None

        host_matches = [
            a for a in self.agents.values()
            if a.hostname == key or compute_profile_key(a.hostname, a.name) == key
        ]
        if host_matches:
            host_matches.sort(key=lambda a: a.registered_at, reverse=True)
            off_ag = host_matches[0]
            return off_ag, compute_profile_key(off_ag.hostname, off_ag.name), off_ag.name, None

        norm_ip = self._normalize_ip_key(key)
        if norm_ip:
            ip_matches = [a for a in self.agents.values() if self._normalize_ip_key(a.remote_ip) == norm_ip]
            if len(ip_matches) == 1:
                off_ag = ip_matches[0]
                return off_ag, compute_profile_key(off_ag.hostname, off_ag.name), off_ag.name, None

        # 3) Persisted profile / audit log host_key or historical target_name
        norm_key = normalize_target_name(key, "")
        for cand in (key, norm_key):
            if cand in self.target_profiles:
                prof = self.target_profiles[cand]
                names = prof.get("target_names") or []
                disp = names[-1] if names else cand
                return None, cand, disp, None
            if cand in self.target_logs:
                return None, cand, cand, None

        for hk, prof in self.target_profiles.items():
            names = prof.get("target_names") or []
            if key in names or (prof.get("hostname") and prof.get("hostname") == key):
                disp = names[-1] if names else hk
                return None, hk, disp, None

        return None, "", "", f"target '{key}' not found (no online/offline agent or saved profile matched)"

    def get_target_profile(self, target: str) -> dict[str, Any]:
        with self.lock:
            ag, host_key, display_name, err = self._resolve_target_any_locked(target)
            if err or not host_key:
                return {"ok": False, "error": err or "target not found"}
            prof = self.target_profiles.get(host_key)
            if prof is None:
                return {
                    "ok": True,
                    "exists": False,
                    "target": display_name,
                    "agent_id": ag.agent_id if ag else "",
                    "host_key": host_key,
                    "hostname": ag.hostname if ag else "",
                    "os": ag.os_info if ag else "",
                    "data": {},
                    "updated_at": None,
                }
            return {
                "ok": True,
                "exists": True,
                "target": display_name,
                "agent_id": ag.agent_id if ag else "",
                "host_key": host_key,
                "hostname": prof.get("hostname") or (ag.hostname if ag else ""),
                "target_names": list(prof.get("target_names") or []),
                "os": prof.get("os") or (ag.os_info if ag else ""),
                "data": json.loads(json.dumps(prof["data"], ensure_ascii=False)),
                "summary": _summarize_profile_data(prof["data"]),
                "created_at": prof.get("created_at"),
                "updated_at": prof.get("updated_at"),
                "updated_by": prof.get("updated_by", "mcp"),
            }

    def upsert_target_profile(
        self,
        target: str,
        data: Any,
        mode: str = "merge",
        updated_by: str = "mcp",
    ) -> dict[str, Any]:
        if not isinstance(data, dict):
            return {"ok": False, "error": "data must be a JSON object"}
        val_err = _validate_profile_data(data)
        if val_err:
            return {"ok": False, "error": val_err}

        norm_mode = (mode or "merge").strip().lower()
        if norm_mode not in ("merge", "replace"):
            return {"ok": False, "error": "mode must be 'merge' or 'replace'"}

        with self.lock:
            ag, host_key, display_name, err = self._resolve_target_any_locked(target)
            if err or not host_key:
                return {"ok": False, "error": err or "target not found"}

            now = time.time()
            existing = self.target_profiles.get(host_key)
            base_data = existing["data"] if existing else {}
            if norm_mode == "replace":
                merged = _strip_none_profile_values(data)
            else:
                merged = _deep_merge_profile_dict(base_data, data)

            if not isinstance(merged, dict) or not merged:
                # If all keys were removed via null values, remove profile cleanly
                existed = host_key in self.target_profiles
                self.target_profiles.pop(host_key, None)
                if existed:
                    self._save_persisted_profiles_locked()
                return {
                    "ok": True,
                    "exists": False,
                    "deleted": existed,
                    "target": display_name,
                    "agent_id": ag.agent_id if ag else "",
                    "host_key": host_key,
                    "data": {},
                    "updated_at": now,
                }

            encoded_len = len(json.dumps(merged, ensure_ascii=False).encode("utf-8"))
            if encoded_len > MAX_PROFILE_DATA_BYTES:
                return {
                    "ok": False,
                    "error": f"profile data too large ({encoded_len} bytes; limit {MAX_PROFILE_DATA_BYTES} bytes)",
                }

            target_names = list(existing.get("target_names") or []) if existing else []
            if display_name and display_name not in target_names:
                target_names.append(display_name)
                target_names = target_names[-20:]

            entry = {
                "host_key": host_key,
                "hostname": (ag.hostname if ag and ag.hostname else (existing.get("hostname", "") if existing else "")),
                "target_names": target_names,
                "os": (ag.os_info if ag and ag.os_info else (existing.get("os", "") if existing else "")),
                "data": merged,
                "created_at": existing["created_at"] if existing else now,
                "updated_at": now,
                "updated_by": updated_by or "mcp",
            }
            self.target_profiles[host_key] = entry
            while len(self.target_profiles) > MAX_PROFILES_COUNT:
                oldest_hk = min(self.target_profiles.items(), key=lambda kv: kv[1].get("updated_at", 0.0))[0]
                if oldest_hk == host_key:
                    break
                del self.target_profiles[oldest_hk]
            self._save_persisted_profiles_locked()

            return {
                "ok": True,
                "exists": True,
                "target": display_name,
                "agent_id": ag.agent_id if ag else "",
                "host_key": host_key,
                "mode": norm_mode,
                "summary": _summarize_profile_data(merged),
                "data": json.loads(json.dumps(merged, ensure_ascii=False)),
                "updated_at": now,
                "updated_by": entry["updated_by"],
            }

    def delete_target_profile(
        self,
        target: str,
        keys: list[str] | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            ag, host_key, display_name, err = self._resolve_target_any_locked(target)
            if err or not host_key:
                return {"ok": False, "error": err or "target not found"}
            existing = self.target_profiles.get(host_key)
            if existing is None:
                return {
                    "ok": True,
                    "deleted": False,
                    "exists": False,
                    "target": display_name,
                    "host_key": host_key,
                    "message": "no profile saved for this target",
                }

            if not keys:
                del self.target_profiles[host_key]
                self._save_persisted_profiles_locked()
                return {
                    "ok": True,
                    "deleted": True,
                    "exists": False,
                    "target": display_name,
                    "host_key": host_key,
                }

            data_copy = json.loads(json.dumps(existing["data"], ensure_ascii=False))
            removed_keys: list[str] = []
            for k in keys:
                ks = str(k or "").strip()
                if ks and _delete_profile_key_path(data_copy, ks):
                    removed_keys.append(ks)

            if not data_copy:
                del self.target_profiles[host_key]
                self._save_persisted_profiles_locked()
                return {
                    "ok": True,
                    "deleted": True,
                    "exists": False,
                    "removed_keys": removed_keys,
                    "target": display_name,
                    "host_key": host_key,
                    "data": {},
                }

            if removed_keys:
                existing["data"] = data_copy
                existing["updated_at"] = time.time()
                self._save_persisted_profiles_locked()
            return {
                "ok": True,
                "deleted": bool(removed_keys),
                "exists": True,
                "removed_keys": removed_keys,
                "target": display_name,
                "host_key": host_key,
                "summary": _summarize_profile_data(existing["data"]),
                "data": json.loads(json.dumps(existing["data"], ensure_ascii=False)),
            }

    def has_target_profile(self, host_key: str) -> bool:
        with self.lock:
            prof = self.target_profiles.get(host_key)
            return bool(prof and isinstance(prof.get("data"), dict) and prof["data"])

    def get_profile_summary_by_key(self, host_key: str) -> str:
        with self.lock:
            prof = self.target_profiles.get(host_key)
            if not prof:
                return ""
            return _summarize_profile_data(prof.get("data") or {})

    def get_profile_data_by_key(self, host_key: str) -> dict[str, Any] | None:
        with self.lock:
            prof = self.target_profiles.get(host_key)
            if not prof or not isinstance(prof.get("data"), dict) or not prof["data"]:
                return None
            return json.loads(json.dumps(prof["data"], ensure_ascii=False))

    def _session_bucket_key(self, session_id: str) -> str:
        sid = (session_id or "").strip()
        return sid if sid else "__default__"

    def reset_session_profile_reads(self, session_id: str) -> None:
        with self.lock:
            bucket = self._session_bucket_key(session_id)
            self.session_read_profiles[bucket] = set()
            self.session_profile_hinted[bucket] = set()
            while len(self.session_read_profiles) > 500:
                oldest = next(iter(self.session_read_profiles))
                if oldest == "__default__":
                    break
                del self.session_read_profiles[oldest]
            while len(self.session_profile_hinted) > 500:
                oldest = next(iter(self.session_profile_hinted))
                if oldest == "__default__":
                    break
                del self.session_profile_hinted[oldest]

    def mark_session_profile_hinted(self, session_id: str, host_key: str) -> bool:
        """Record profile_hint for (session_id, host_key); return True only on the first time."""
        if not host_key:
            return False
        with self.lock:
            bucket = self._session_bucket_key(session_id)
            s = self.session_profile_hinted.setdefault(bucket, set())
            if host_key in s:
                return False
            s.add(host_key)
            return True

    def mark_session_profile_read(self, session_id: str, host_key: str) -> None:
        if not host_key:
            return
        with self.lock:
            bucket = self._session_bucket_key(session_id)
            s = self.session_read_profiles.setdefault(bucket, set())
            s.add(host_key)

    def has_session_read_profile(self, session_id: str, host_key: str) -> bool:
        if not host_key:
            return True
        with self.lock:
            bucket = self._session_bucket_key(session_id)
            return host_key in self.session_read_profiles.get(bucket, set())

    def record_target_log(
        self,
        *,
        host_key: str,
        target: str,
        agent_id: str,
        source: str,
        action: str,
        ok: bool,
        status: str,
        duration_ms: int,
        request: dict[str, Any],
        response: dict[str, Any],
    ) -> dict[str, Any]:
        hk = (host_key or "").strip() or normalize_target_name("", target)
        entry = {
            "log_id": f"log_{secrets.token_hex(6)}",
            "ts": time.time(),
            "source": (source or "mcp").strip().lower(),
            "action": str(action or ""),
            "target": str(target or hk),
            "agent_id": str(agent_id or ""),
            "host_key": hk,
            "ok": bool(ok),
            "status": str(status or ("ok" if ok else "error")),
            "duration_ms": max(0, int(duration_ms)),
            "request": request,
            "response": response,
        }
        with self.lock:
            dq = self.target_logs.get(hk)
            if dq is None:
                dq = deque(maxlen=MAX_TARGET_LOGS_PER_HOST)
                self.target_logs[hk] = dq
                while len(self.target_logs) > MAX_TARGET_LOG_HOSTS:
                    oldest_key = next(iter(self.target_logs))
                    if oldest_key == hk:
                        break
                    del self.target_logs[oldest_key]
            dq.append(entry)
        return entry

    def get_target_logs(
        self,
        target: str,
        limit: int = 100,
        source: str = "",
        action: str = "",
    ) -> dict[str, Any]:
        lim = max(1, min(MAX_TARGET_LOGS_PER_HOST, int(limit or 100)))
        src_filter = (source or "").strip().lower()
        act_filter = (action or "").strip().lower()
        with self.lock:
            ag, host_key, display_name, err = self._resolve_target_any_locked(target)
            if err or not host_key:
                return {"ok": False, "error": err or "target not found"}
            dq = self.target_logs.get(host_key)
            all_items = list(dq) if dq else []
            all_items.reverse()  # newest first
            filtered: list[dict[str, Any]] = []
            for item in all_items:
                if src_filter and item.get("source") != src_filter:
                    continue
                if act_filter and item.get("action") != act_filter:
                    continue
                filtered.append(item)
                if len(filtered) >= lim:
                    break
            return {
                "ok": True,
                "target": display_name,
                "agent_id": ag.agent_id if ag else "",
                "status": ("online" if ag.is_online(self.offline_after) else "offline") if ag else "offline",
                "hostname": ag.hostname if ag else (self.target_profiles.get(host_key, {}).get("hostname", "")),
                "host_key": host_key,
                "has_profile": self.has_target_profile(host_key),
                "total": len(all_items),
                "count": len(filtered),
                "logs": filtered,
            }

    @staticmethod
    def _join_code_status(meta: dict[str, Any], now: float | None = None) -> str:
        ts = time.time() if now is None else now
        if meta.get("revoked"):
            return "revoked"
        max_uses = int(meta.get("max_uses", 1))
        if max_uses > 0 and meta["uses"] >= max_uses:
            return "used"
        expires_at = meta.get("expires_at")
        if expires_at is not None and expires_at <= ts:
            return "expired"
        return "active"

    def cleanup_expired_codes(self) -> None:
        now = time.time()
        inactive: list[tuple[str, float]] = []
        to_delete: list[str] = []
        for code, meta in self.join_codes.items():
            status = self._join_code_status(meta, now)
            if status == "active":
                continue
            ref_ts = max(
                float(meta.get("created_at") or 0.0),
                float(meta.get("revoked_at") or 0.0),
                float(meta.get("expires_at") or 0.0),
            )
            if ref_ts < now - 86400:
                to_delete.append(code)
            else:
                inactive.append((code, ref_ts))

        removed_persisted = False
        for code in to_delete:
            meta = self.join_codes.pop(code, None)
            if meta is not None and self._is_persisted_code(meta):
                removed_persisted = True

        if len(inactive) > 200:
            inactive.sort(key=lambda item: item[1])
            for code, _ in inactive[: len(inactive) - 200]:
                meta = self.join_codes.pop(code, None)
                if meta is not None and self._is_persisted_code(meta):
                    removed_persisted = True

        if removed_persisted:
            self._save_persisted_codes_locked()

    def create_join_code(
        self,
        name_override: str = "",
        ttl_minutes: int | None = None,
        idle_minutes: int | None = None,
        max_uses: int | None = None,
        permanent: bool = False,
    ) -> dict[str, Any]:
        is_permanent_req = bool(permanent)
        if is_permanent_req:
            ttl_val = 0
            idle_val = 0
            max_uses_val = 0
        else:
            ttl_val = 10 if ttl_minutes is None else max(0, min(1440, int(ttl_minutes)))
            idle_val = 30 if idle_minutes is None else max(0, min(1440, int(idle_minutes)))
            max_uses_val = 1 if max_uses is None else max(0, min(100, int(max_uses)))

        is_permanent = is_permanent_req or (ttl_val == 0 and idle_val == 0 and max_uses_val == 0)
        now = time.time()
        expires_at: float | None = None if ttl_val == 0 else (now + ttl_val * 60)

        def _gen_code() -> str:
            if expires_at is None:
                return f"perm_{secrets.token_hex(10)}"
            return f"{secrets.randbelow(900000) + 100000}"

        code = _gen_code()
        with self.lock:
            self.cleanup_expired_codes()
            while code in self.join_codes:
                code = _gen_code()
            self.join_codes[code] = {
                "code": code,
                "permanent": is_permanent,
                "created_at": now,
                "expires_at": expires_at,
                "ttl_minutes": ttl_val,
                "max_uses": max_uses_val,
                "uses": 0,
                "name_override": name_override.strip(),
                "idle_minutes": idle_val,
                "revoked": False,
                "revoked_at": None,
                "renew_count": 0,
                "last_renewed_at": None,
                "registered_targets": [],
            }
            if self._is_persisted_code(self.join_codes[code]):
                self._save_persisted_codes_locked()
        return {
            "code": code,
            "permanent": is_permanent,
            "ttl_minutes": ttl_val,
            "idle_minutes": idle_val,
            "max_uses": max_uses_val,
            "name_override": name_override.strip(),
            "expires_at": expires_at,
        }

    def register_agent(
        self,
        code: str,
        hostname: str,
        explicit_name: str,
        os_info: str,
        arch: str,
        runtime: str,
        cwd: str,
        user: str,
        remote_ip: str,
        idle_minutes: int | None = None,
        lan_ips: list[str] | None = None,
        direct_capable: bool = False,
    ) -> tuple[AgentRecord | None, str | None]:
        code = (code or "").strip()
        if not code:
            return None, "missing join code"

        with self.lock:
            self.cleanup_expired_codes()
            now = time.time()
            code_meta = self.join_codes.get(code)
            join_code_ref = ""
            join_key_hash = ""
            can_persist_code = False
            if code_meta is not None:
                status = self._join_code_status(code_meta, now)
                if status == "revoked":
                    return None, "join code has been revoked"
                if status == "used":
                    return None, "join code already used"
                if status == "expired":
                    return None, "invalid or expired join code"
                code_meta["uses"] += 1
                code_name_override = code_meta.get("name_override", "")
                code_idle = int(code_meta.get("idle_minutes", 30))
                effective_idle = int(idle_minutes) if idle_minutes is not None else code_idle
                join_code_ref = code
                can_persist_code = self._is_persisted_code(code_meta)
            elif self.static_join_key and hmac.compare_digest(code, self.static_join_key):
                code_name_override = ""
                effective_idle = int(idle_minutes) if idle_minutes is not None else 30
                join_code_ref = STATIC_JOIN_KEY_MARKER
                join_key_hash = _hash_session_token(self.static_join_key)
                can_persist_code = True
            else:
                return None, "invalid or expired join code"

            raw_host = (hostname or "").strip()
            remembered_alias = self.host_aliases.get(raw_host, "") if raw_host else ""
            base_name = normalize_target_name(hostname, explicit_name or code_name_override or remembered_alias)
            assigned_name = self._assign_target_name_locked(base_name)
            agent_id = f"agt_{secrets.token_hex(6)}"
            agent_token = secrets.token_hex(24)
            clamped_idle = max(0, min(1440, int(effective_idle)))
            is_persistent = bool(can_persist_code and clamped_idle == 0)
            rec = AgentRecord(
                agent_id=agent_id,
                name=assigned_name,
                agent_token=agent_token,
                hostname=hostname or "unknown",
                os_info=os_info or "unknown",
                arch=arch or "unknown",
                runtime=runtime or "unknown",
                cwd=cwd or "/",
                user=user or "unknown",
                remote_ip=remote_ip,
                idle_minutes=clamped_idle,
                join_code=join_code_ref,
                join_key_hash=join_key_hash,
                persistent=is_persistent,
                lan_ips=lan_ips,
                direct_capable=direct_capable,
            )
            self.agents[agent_id] = rec
            if rec.persistent:
                self._save_persisted_agents_locked()
            if code_meta is not None:
                code_meta["registered_targets"].append({
                    "agent_id": rec.agent_id,
                    "name": rec.name,
                    "hostname": rec.hostname,
                    "remote_ip": rec.remote_ip,
                    "registered_at": rec.registered_at,
                })
                if len(code_meta["registered_targets"]) > 100:
                    code_meta["registered_targets"] = code_meta["registered_targets"][-100:]
                if self._is_persisted_code(code_meta):
                    self._save_persisted_codes_locked()
            return rec, None

    def _assign_target_name_locked(self, base_name: str) -> str:
        # Remove offline agents sharing the base_name so a rebuilt pod takes over cleanly.
        offline_same = [
            aid
            for aid, ag in self.agents.items()
            if ag.name == base_name and not ag.is_online(self.offline_after)
        ]
        removed_persistent = False
        for aid in offline_same:
            if self.agents[aid].persistent:
                removed_persistent = True
            del self.agents[aid]
        if removed_persistent:
            self._save_persisted_agents_locked()

        live_names = {
            ag.name for ag in self.agents.values() if ag.is_online(self.offline_after)
        }
        if base_name not in live_names:
            return base_name

        idx = 2
        while f"{base_name}-{idx}" in live_names:
            idx += 1
        return f"{base_name}-{idx}"

    def authenticate_agent(self, agent_id: str, bearer_token: str) -> AgentRecord | None:
        if not agent_id or not bearer_token:
            return None
        provided_hash = _hash_session_token(bearer_token)
        with self.lock:
            ag = self.agents.get(agent_id)
            if ag is None or ag.disconnected or not ag.agent_token_hash:
                return None
            if not hmac.compare_digest(ag.agent_token_hash, provided_hash):
                return None
            return ag

    def touch_agent_poll(self, ag: AgentRecord, remote_ip: str = "") -> None:
        now = time.time()
        with self.lock:
            was_reconnecting = ag.last_poll_at <= 0.0
            ag.last_poll_at = now
            ag.last_seen_at = now
            if remote_ip:
                ag.remote_ip = remote_ip
            if ag.persistent and (
                was_reconnecting
                or (now - ag.last_persisted_seen_at) >= PERSISTED_AGENT_SEEN_SAVE_INTERVAL
            ):
                ag.last_persisted_seen_at = now
                self._save_persisted_agents_locked()

    @staticmethod
    def _normalize_ip_key(ip: str) -> str:
        val = (ip or "").strip()
        if val.lower().startswith("::ffff:"):
            val = val[7:]
        return val

    def _resolve_target_locked(self, target: str) -> tuple[AgentRecord | None, str | None]:
        key = (target or "").strip()
        if not key:
            return None, "target is required"
        if key in self.agents:
            ag = self.agents[key]
            if not ag.is_online(self.offline_after):
                return None, f"target '{ag.name}' ({ag.agent_id}) is offline"
            return ag, None

        online_matches = [
            ag for ag in self.agents.values()
            if ag.name == key and ag.is_online(self.offline_after)
        ]
        if online_matches:
            online_matches.sort(key=lambda a: a.registered_at, reverse=True)
            return online_matches[0], None

        # Unique remote IP match among online targets
        norm_ip = self._normalize_ip_key(key)
        if norm_ip:
            ip_online = [
                ag for ag in self.agents.values()
                if ag.is_online(self.offline_after) and self._normalize_ip_key(ag.remote_ip) == norm_ip
            ]
            if len(ip_online) == 1:
                return ip_online[0], None
            if len(ip_online) > 1:
                ip_online.sort(key=lambda a: a.name)
                candidates = ", ".join(f"{a.name} ({a.agent_id})" for a in ip_online)
                return None, f"multiple online targets share IP '{key}': {candidates}. Specify target name or agent_id."

        any_matches = [ag for ag in self.agents.values() if ag.name == key]
        if any_matches:
            return None, f"target '{key}' is offline"

        if norm_ip:
            ip_offline = [
                ag for ag in self.agents.values()
                if self._normalize_ip_key(ag.remote_ip) == norm_ip
            ]
            if ip_offline:
                names = ", ".join(sorted({a.name for a in ip_offline}))
                return None, f"target with IP '{key}' ({names}) is offline"

        online_names = sorted(
            ag.name for ag in self.agents.values() if ag.is_online(self.offline_after)
        )
        hint = f" Online targets: {', '.join(online_names)}" if online_names else " No targets are currently online."
        return None, f"target '{key}' not found.{hint}"

    def resolve_target(self, target: str) -> tuple[AgentRecord | None, str | None]:
        with self.lock:
            return self._resolve_target_locked(target)

    def rename_target(
        self,
        target: str,
        new_name: str,
        remember: bool = True,
    ) -> dict[str, Any]:
        cleaned = SAFE_NAME_RE.sub("-", (new_name or "").strip()).strip("-.")[:64]
        if not cleaned:
            return {
                "ok": False,
                "error": "new_name is required and must contain valid characters (letters, digits, _, ., -)",
            }

        with self.lock:
            ag, err = self._resolve_target_locked(target)
            if err or ag is None:
                return {"ok": False, "error": err or "target not found"}

            for other in self.agents.values():
                if (
                    other.agent_id != ag.agent_id
                    and other.name == cleaned
                    and other.is_online(self.offline_after)
                ):
                    return {
                        "ok": False,
                        "error": f"target name '{cleaned}' is already in use by online target {other.agent_id}",
                    }

            # Clean up any stale offline records that previously held the new name
            offline_conflicts = [
                aid
                for aid, other in self.agents.items()
                if aid != ag.agent_id
                and other.name == cleaned
                and not other.is_online(self.offline_after)
            ]
            removed_persistent = False
            for aid in offline_conflicts:
                if self.agents[aid].persistent:
                    removed_persistent = True
                del self.agents[aid]

            old_name = ag.name
            ag.name = cleaned
            if ag.persistent or removed_persistent:
                self._save_persisted_agents_locked()

            alias_remembered = False
            raw_host = (ag.hostname or "").strip()
            generic_hosts = {"", "unknown", "localhost", "localhost.localdomain"}
            if (
                remember
                and raw_host.lower() not in generic_hosts
                and not K8S_DEPLOY_RE.match(raw_host)
            ):
                self.host_aliases[raw_host] = cleaned
                while len(self.host_aliases) > 500:
                    oldest_key = next(iter(self.host_aliases))
                    del self.host_aliases[oldest_key]
                self._save_persisted_codes_locked()
                alias_remembered = True

            return {
                "ok": True,
                "agent_id": ag.agent_id,
                "old_name": old_name,
                "name": ag.name,
                "hostname": ag.hostname,
                "remote_ip": ag.remote_ip,
                "alias_remembered": alias_remembered,
            }

    def list_targets(self, include_offline: bool = False) -> list[dict[str, Any]]:
        with self.lock:
            items = []
            for ag in self.agents.values():
                if include_offline or ag.is_online(self.offline_after):
                    summary = ag.to_summary(self.offline_after)
                    hk = compute_profile_key(ag.hostname, ag.name)
                    prof = self.target_profiles.get(hk)
                    has_prof = bool(prof and isinstance(prof.get("data"), dict) and prof["data"])
                    summary["profile_key"] = hk
                    summary["has_profile"] = has_prof
                    summary["profile_updated_at"] = prof.get("updated_at") if has_prof else None
                    summary["profile_summary"] = _summarize_profile_data(prof["data"]) if has_prof else ""
                    summary["log_count"] = len(self.target_logs.get(hk, ()))
                    items.append(summary)
            items.sort(key=lambda x: (0 if x["status"] == "online" else 1, x["name"]))
            return items

    def dispatch_task(
        self,
        agent: AgentRecord,
        action: str,
        payload: dict[str, Any],
        wait_timeout: float = 35.0,
    ) -> dict[str, Any]:
        task_id = f"tsk_{secrets.token_hex(6)}"
        done_event = threading.Event()
        result_holder: dict[str, Any] = {}
        task = {"task_id": task_id, "action": action, **payload}

        with self.lock:
            if agent.disconnected or not agent.is_online(self.offline_after):
                return {"ok": False, "error": f"target '{agent.name}' is offline"}
            agent.pending_tasks[task_id] = (done_event, result_holder)
            agent.last_task_at = time.time()
            agent.task_queue.put(task)

        finished = done_event.wait(timeout=wait_timeout)
        with self.lock:
            agent.pending_tasks.pop(task_id, None)

        if not finished:
            return {
                "ok": False,
                "error": f"timed out after {wait_timeout:.1f}s waiting for '{agent.name}'",
            }
        return result_holder

    def submit_task_result(self, agent: AgentRecord, task_id: str, result: dict[str, Any]) -> bool:
        with self.lock:
            entry = agent.pending_tasks.get(task_id)
            if entry is None:
                return False
            ev, holder = entry
            holder.update(result)
            ev.set()
            return True

    def disconnect_target(self, target: str) -> dict[str, Any]:
        ag, err = self.resolve_target(target)
        if err or ag is None:
            return {"ok": False, "error": err or "target not found"}

        res = self.dispatch_task(ag, "shutdown", {}, wait_timeout=8.0)
        with self.lock:
            ag.disconnected = True
            was_persistent = ag.persistent
            ag.persistent = False
            for tid, (ev, holder) in list(ag.pending_tasks.items()):
                holder.update({"ok": False, "error": "target disconnected"})
                ev.set()
            ag.pending_tasks.clear()
            if was_persistent:
                self._save_persisted_agents_locked()
        return {
            "ok": True,
            "target": ag.name,
            "agent_id": ag.agent_id,
            "agent_ack": res,
        }

    def list_join_codes(
        self,
        hub_url: str = "",
        include_inactive: bool = True,
        status_filter: str = "",
    ) -> dict[str, Any]:
        status_filter = (status_filter or "").strip().lower()
        now = time.time()
        summary = {"total": 0, "active": 0, "used": 0, "expired": 0, "revoked": 0}
        items: list[dict[str, Any]] = []

        with self.lock:
            self.cleanup_expired_codes()
            for code, meta in self.join_codes.items():
                st = self._join_code_status(meta, now)
                summary["total"] += 1
                if st in summary:
                    summary[st] += 1

                if not include_inactive and st != "active":
                    continue
                if status_filter and st != status_filter:
                    continue

                expires_at = meta.get("expires_at")
                max_uses = int(meta.get("max_uses", 1))
                if st == "active":
                    rem_sec: int | None = int(max(0, expires_at - now)) if expires_at is not None else None
                    rem_uses: int | None = max(0, max_uses - meta["uses"]) if max_uses > 0 else None
                else:
                    rem_sec = 0 if expires_at is not None else None
                    rem_uses = 0 if max_uses > 0 else None
                cmds = (
                    _build_join_commands(
                        hub_url,
                        code,
                        meta.get("name_override", ""),
                        meta.get("idle_minutes", 30),
                    )
                    if (hub_url and st == "active")
                    else None
                )
                items.append({
                    "code": code,
                    "permanent": bool(meta.get("permanent", False)),
                    "status": st,
                    "uses": meta["uses"],
                    "max_uses": max_uses,
                    "remaining_uses": rem_uses,
                    "name_override": meta.get("name_override", ""),
                    "ttl_minutes": meta.get("ttl_minutes", 10),
                    "idle_minutes": meta.get("idle_minutes", 30),
                    "created_at": meta["created_at"],
                    "expires_at": expires_at,
                    "remaining_seconds": rem_sec,
                    "revoked_at": meta.get("revoked_at"),
                    "renew_count": int(meta.get("renew_count", 0)),
                    "last_renewed_at": meta.get("last_renewed_at"),
                    "can_renew": st in ("active", "expired") and expires_at is not None,
                    "registered_targets": list(meta.get("registered_targets", [])),
                    "commands": cmds,
                })

        items.sort(key=lambda x: (0 if x["status"] == "active" else 1, -x["created_at"]))
        return {"summary": summary, "count": len(items), "codes": items}

    def renew_join_code(self, code: str, extend_minutes: int = 30) -> dict[str, Any]:
        code = (code or "").strip()
        if not code:
            return {"ok": False, "error": "code is required"}
        extend_minutes = max(1, min(1440, int(extend_minutes)))
        now = time.time()
        with self.lock:
            self.cleanup_expired_codes()
            meta = self.join_codes.get(code)
            if meta is None:
                return {"ok": False, "error": f"join code '{code}' not found"}
            st = self._join_code_status(meta, now)
            if st == "revoked":
                return {"ok": False, "error": f"join code '{code}' has been revoked and cannot be renewed"}
            if st == "used":
                return {"ok": False, "error": f"join code '{code}' is already used and cannot be renewed"}
            if meta.get("expires_at") is None:
                return {"ok": False, "error": f"join code '{code}' has no expiration and does not need renewal"}

            base_ts = max(float(meta["expires_at"]), now)
            meta["expires_at"] = base_ts + extend_minutes * 60
            meta["ttl_minutes"] = int(meta.get("ttl_minutes", 10)) + extend_minutes
            meta["renew_count"] = int(meta.get("renew_count", 0)) + 1
            meta["last_renewed_at"] = now
            rem_sec = int(max(0, meta["expires_at"] - now))
            return {
                "ok": True,
                "code": code,
                "status": "active",
                "previous_status": st,
                "extended_minutes": extend_minutes,
                "ttl_minutes": meta["ttl_minutes"],
                "expires_at": meta["expires_at"],
                "remaining_seconds": rem_sec,
                "renew_count": meta["renew_count"],
                "name_override": meta.get("name_override", ""),
                "idle_minutes": meta.get("idle_minutes", 30),
            }

    def revoke_join_code(self, code: str, disconnect_targets: bool = False) -> dict[str, Any]:
        code = (code or "").strip()
        if not code:
            return {"ok": False, "error": "code is required"}
        now = time.time()
        targets_to_disconnect: list[str] = []
        with self.lock:
            self.cleanup_expired_codes()
            meta = self.join_codes.get(code)
            if meta is None:
                return {"ok": False, "error": f"join code '{code}' not found"}
            st = self._join_code_status(meta, now)
            if st != "active":
                return {"ok": False, "error": f"join code '{code}' is already {st}"}
            meta["revoked"] = True
            meta["revoked_at"] = now
            if self._is_persisted_code(meta):
                self._save_persisted_codes_locked()
            seen_ids: set[str] = set()
            persisted_agents_changed = False
            for ag in self.agents.values():
                if ag.join_code == code:
                    if ag.persistent:
                        ag.persistent = False
                        persisted_agents_changed = True
                    if disconnect_targets:
                        if ag.is_online(self.offline_after):
                            seen_ids.add(ag.agent_id)
                            targets_to_disconnect.append(ag.agent_id)
                        else:
                            ag.disconnected = True
            if disconnect_targets:
                for entry in meta.get("registered_targets", []):
                    aid = str(entry.get("agent_id") or "")
                    if not aid or aid in seen_ids:
                        continue
                    ag = self.agents.get(aid)
                    if ag is not None and ag.is_online(self.offline_after):
                        seen_ids.add(aid)
                        targets_to_disconnect.append(aid)
            if persisted_agents_changed:
                self._save_persisted_agents_locked()

        disconnected: list[dict[str, Any]] = []
        for aid in targets_to_disconnect:
            dres = self.disconnect_target(aid)
            if dres.get("ok"):
                disconnected.append({
                    "agent_id": dres.get("agent_id", aid),
                    "target": dres.get("target", ""),
                })

        res: dict[str, Any] = {"ok": True, "code": code, "status": "revoked"}
        if disconnect_targets:
            res["disconnected_targets"] = disconnected
            res["disconnected_count"] = len(disconnected)
        return res

    def purge_inactive_codes(self) -> int:
        now = time.time()
        with self.lock:
            to_delete = [
                code
                for code, meta in self.join_codes.items()
                if self._join_code_status(meta, now) != "active"
            ]
            removed_persisted = False
            for code in to_delete:
                meta = self.join_codes.pop(code, None)
                if meta is not None and self._is_persisted_code(meta):
                    removed_persisted = True
            if removed_persisted:
                self._save_persisted_codes_locked()
            return len(to_delete)

    def purge_offline_targets(self) -> int:
        with self.lock:
            to_delete = [
                aid
                for aid, ag in self.agents.items()
                if not ag.is_online(self.offline_after)
            ]
            removed_persistent = False
            for aid in to_delete:
                if self.agents[aid].persistent:
                    removed_persistent = True
                del self.agents[aid]
            if removed_persistent:
                self._save_persisted_agents_locked()
            return len(to_delete)

    def get_overview(self, hub_url: str) -> dict[str, Any]:
        now = time.time()
        with self.lock:
            self.cleanup_expired_codes()
            online_targets = sum(1 for ag in self.agents.values() if ag.is_online(self.offline_after))
            total_targets = len(self.agents)
            code_counts = {"total": 0, "active": 0, "used": 0, "expired": 0, "revoked": 0}
            for meta in self.join_codes.values():
                st = self._join_code_status(meta, now)
                code_counts["total"] += 1
                if st in code_counts:
                    code_counts[st] += 1
            mode_info = self.get_mode_status()
            tunnel_info = self.get_tunnel_status(include_logs=False)
            return {
                "server": SERVER_NAME,
                "version": SERVER_VERSION,
                "tls": self.tls_enabled,
                "tunnel": tunnel_info,
                "readonly": mode_info["readonly"],
                "mode": mode_info["mode"],
                "readwrite_expires_at": mode_info["readwrite_expires_at"],
                "readwrite_remaining_seconds": mode_info["readwrite_remaining_seconds"],
                "public_url": hub_url,
                "github_repo": self.github_repo,
                "offline_after": self.offline_after,
                "uptime_seconds": int(max(0, now - self.started_at)),
                "online_targets": online_targets,
                "offline_targets": total_targets - online_targets,
                "total_targets": total_targets,
                "profiles_count": len(self.target_profiles),
                "code_counts": code_counts,
                "mcp_sessions": len(self.mcp_sessions),
                "sse_sessions": len(self.sse_sessions),
                "auth": self.get_admin_auth_config(),
            }

    def check_update(self, tag: str = "", include_releases: bool = False) -> dict[str, Any]:
        try:
            return fetch_release_info(
                repo=self.github_repo,
                tag=tag,
                github_token=self.github_token,
                api_base=self.github_api_base,
                include_releases=include_releases,
            )
        except Exception as exc:
            return {
                "ok": False,
                "repo": self.github_repo,
                "current_version": SERVER_VERSION,
                "error": str(exc),
            }

    def apply_update(self, tag: str = "", force: bool = False) -> dict[str, Any]:
        if not self.update_lock.acquire(blocking=False):
            return {"ok": False, "error": "an update is already in progress"}
        try:
            return apply_release_update(
                repo=self.github_repo,
                tag=tag,
                target_dir=self.install_dir,
                github_token=self.github_token,
                api_base=self.github_api_base,
                force=force,
            )
        except Exception as exc:
            return {
                "ok": False,
                "repo": self.github_repo,
                "current_version": SERVER_VERSION,
                "error": str(exc),
            }
        finally:
            self.update_lock.release()

    # ── Staged file management (streaming out-of-band file transfer) ──

    def cleanup_expired_staged_files(self) -> int:
        now = time.time()
        removed_paths: list[str] = []
        with self.lock:
            expired_ids = [
                fid
                for fid, meta in self.staged_files.items()
                if meta["expires_at"] <= now
            ]
            for fid in expired_ids:
                meta = self.staged_files.pop(fid, None)
                if meta and meta.get("path"):
                    removed_paths.append(str(meta["path"]))
            for meta in self.staged_files.values():
                grants = meta.get("download_tokens")
                if isinstance(grants, dict):
                    dead = [tok for tok, g in grants.items() if g["expires_at"] <= now]
                    for tok in dead:
                        grants.pop(tok, None)
            expired_uploads = [
                gid for gid, ug in self.upload_grants.items() if ug["expires_at"] <= now
            ]
            for gid in expired_uploads:
                self.upload_grants.pop(gid, None)
        for p in removed_paths:
            try:
                os.unlink(p)
            except OSError:
                pass
        return len(removed_paths)

    def stage_file_from_chunks(
        self,
        chunks: Any,
        filename: str = "",
        max_bytes: int = MAX_STAGED_FILE_BYTES,
        ttl_seconds: int = STAGED_FILE_TTL_SECONDS,
    ) -> dict[str, Any]:
        self.cleanup_expired_staged_files()
        file_id = f"stg_{secrets.token_hex(12)}"
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        disk_path = self.staging_dir / f"{file_id}.bin"
        hasher = hashlib.sha256()
        total_bytes = 0
        try:
            with open(disk_path, "wb") as fh:
                for chunk in chunks:
                    if not chunk:
                        continue
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise ValueError(f"file too large (exceeds limit of {max_bytes} bytes)")
                    hasher.update(chunk)
                    fh.write(chunk)
        except Exception:
            try:
                disk_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        now = time.time()
        ttl = max(30, min(3600, int(ttl_seconds)))
        sha256_hex = hasher.hexdigest()
        clean_name = os.path.basename((filename or "").strip()) or f"{file_id}.bin"
        meta = {
            "file_id": file_id,
            "path": str(disk_path),
            "filename": clean_name,
            "size_bytes": total_bytes,
            "sha256": sha256_hex,
            "created_at": now,
            "expires_at": now + ttl,
            "download_tokens": {},
        }
        with self.lock:
            self.staged_files[file_id] = meta
        return {
            "ok": True,
            "file_id": file_id,
            "filename": clean_name,
            "size_bytes": total_bytes,
            "sha256": sha256_hex,
            "expires_in_seconds": ttl,
        }

    def create_download_grant(
        self,
        file_id: str,
        agent_id: str,
        ttl_seconds: int = 300,
    ) -> dict[str, Any] | None:
        self.cleanup_expired_staged_files()
        now = time.time()
        with self.lock:
            meta = self.staged_files.get(file_id)
            if meta is None or meta["expires_at"] <= now:
                return None
            if not os.path.isfile(meta["path"]):
                self.staged_files.pop(file_id, None)
                return None
            dl_token = secrets.token_urlsafe(24)
            meta["download_tokens"][dl_token] = {
                "agent_id": agent_id,
                "expires_at": now + max(30, min(600, int(ttl_seconds))),
            }
            return {
                "file_id": file_id,
                "download_token": dl_token,
                "filename": meta["filename"],
                "size_bytes": meta["size_bytes"],
                "sha256": meta["sha256"],
            }

    def verify_download_grant(
        self,
        file_id: str,
        agent_id: str,
        download_token: str,
    ) -> dict[str, Any] | None:
        if not file_id or not agent_id or not download_token:
            return None
        now = time.time()
        with self.lock:
            meta = self.staged_files.get(file_id)
            if meta is None or meta["expires_at"] <= now:
                return None
            grants = meta.get("download_tokens") or {}
            matched_key: str | None = None
            for tok, grant in grants.items():
                if hmac.compare_digest(tok, download_token):
                    if grant["agent_id"] == agent_id and grant["expires_at"] > now:
                        matched_key = tok
                    break
            if matched_key is None:
                return None
            grants.pop(matched_key, None)
            if not os.path.isfile(meta["path"]):
                return None
            return {
                "file_id": file_id,
                "path": meta["path"],
                "filename": meta["filename"],
                "size_bytes": meta["size_bytes"],
                "sha256": meta["sha256"],
            }

    def delete_staged_file(self, file_id: str) -> bool:
        disk_path = ""
        with self.lock:
            meta = self.staged_files.pop(file_id, None)
            if meta:
                disk_path = str(meta.get("path") or "")
        if disk_path:
            try:
                os.unlink(disk_path)
            except OSError:
                pass
            return True
        return False

    def cleanup_staging_dir(self) -> None:
        with self.lock:
            self.staged_files.clear()
            self.upload_grants.clear()
        try:
            if self.staging_dir.exists():
                shutil.rmtree(self.staging_dir, ignore_errors=True)
        except OSError:
            pass

    def get_staged_file_meta(self, file_id: str) -> dict[str, Any] | None:
        if not file_id:
            return None
        now = time.time()
        with self.lock:
            meta = self.staged_files.get(file_id)
            if meta is None or meta["expires_at"] <= now:
                return None
            if not os.path.isfile(meta["path"]):
                return None
            return {
                "file_id": file_id,
                "path": meta["path"],
                "filename": meta["filename"],
                "size_bytes": meta["size_bytes"],
                "sha256": meta["sha256"],
            }

    def create_upload_grant(
        self,
        agent_id: str,
        remote_path: str,
        max_bytes: int = MAX_STAGED_FILE_BYTES,
        ttl_seconds: int = 300,
    ) -> dict[str, Any]:
        self.cleanup_expired_staged_files()
        now = time.time()
        grant_id = f"upg_{secrets.token_hex(12)}"
        upload_token = secrets.token_urlsafe(24)
        norm_name = os.path.basename((remote_path or "").replace("\\", "/").rstrip("/")) or f"{grant_id}.bin"
        eff_max = max(1, min(MAX_STAGED_FILE_BYTES, int(max_bytes or MAX_STAGED_FILE_BYTES)))
        ttl = max(30, min(900, int(ttl_seconds or 300)))
        grant = {
            "grant_id": grant_id,
            "agent_id": agent_id,
            "upload_token": upload_token,
            "filename": norm_name,
            "max_bytes": eff_max,
            "created_at": now,
            "expires_at": now + ttl,
            "used": False,
            "file_id": "",
            "size_bytes": 0,
            "sha256": "",
        }
        with self.lock:
            self.upload_grants[grant_id] = grant
        return {
            "grant_id": grant_id,
            "upload_token": upload_token,
            "filename": norm_name,
            "max_bytes": eff_max,
        }

    def consume_upload_grant(
        self,
        grant_id: str,
        agent_id: str,
        upload_token: str,
    ) -> dict[str, Any] | None:
        if not grant_id or not agent_id or not upload_token:
            return None
        now = time.time()
        with self.lock:
            grant = self.upload_grants.get(grant_id)
            if grant is None or grant["expires_at"] <= now or grant.get("used"):
                return None
            if grant["agent_id"] != agent_id:
                return None
            if not hmac.compare_digest(grant["upload_token"], upload_token):
                return None
            grant["used"] = True
            return {
                "grant_id": grant_id,
                "agent_id": agent_id,
                "filename": grant["filename"],
                "max_bytes": grant["max_bytes"],
            }

    def attach_upload_grant_file(
        self,
        grant_id: str,
        file_id: str,
        size_bytes: int,
        sha256: str,
    ) -> None:
        with self.lock:
            grant = self.upload_grants.get(grant_id)
            if grant is not None:
                grant["file_id"] = file_id
                grant["size_bytes"] = size_bytes
                grant["sha256"] = sha256

    def get_upload_grant(self, grant_id: str) -> dict[str, Any] | None:
        with self.lock:
            grant = self.upload_grants.get(grant_id)
            return dict(grant) if grant is not None else None

    def delete_upload_grant(self, grant_id: str) -> None:
        with self.lock:
            self.upload_grants.pop(grant_id, None)

    def pull_remote_file(
        self,
        target: str,
        remote_path: str,
        timeout_seconds: int = 120,
        max_bytes: int = MAX_STAGED_FILE_BYTES,
    ) -> dict[str, Any]:
        """Pull a file from a connected agent into Hub staging (allowed in readonly mode)."""
        remote_path = (remote_path or "").strip()
        if not remote_path:
            return {"ok": False, "error": "remote_path is required"}

        ag, err = self.resolve_target(target)
        if err or ag is None:
            return {"ok": False, "error": err or "target not found"}

        timeout_s = max(10, min(600, int(timeout_seconds or 120)))
        eff_max = max(1, min(MAX_STAGED_FILE_BYTES, int(max_bytes or MAX_STAGED_FILE_BYTES)))
        grant = self.create_upload_grant(
            agent_id=ag.agent_id,
            remote_path=remote_path,
            max_bytes=eff_max,
            ttl_seconds=timeout_s + 60,
        )
        grant_id = grant["grant_id"]
        payload = {
            "grant_id": grant_id,
            "upload_token": grant["upload_token"],
            "remote_path": remote_path,
            "max_bytes": eff_max,
            "timeout_seconds": timeout_s,
        }
        staged_file_id = ""
        try:
            res = self.dispatch_task(ag, "push_file", payload, wait_timeout=timeout_s + 15.0)
            ug = self.get_upload_grant(grant_id) or {}
            staged_file_id = str(ug.get("file_id") or "")
            if not res.get("ok"):
                if staged_file_id:
                    self.delete_staged_file(staged_file_id)
                return {
                    "ok": False,
                    "target": ag.name,
                    "agent_id": ag.agent_id,
                    "remote_path": remote_path,
                    "error": str(res.get("error") or "agent failed to push file"),
                }
            if not staged_file_id:
                return {
                    "ok": False,
                    "target": ag.name,
                    "agent_id": ag.agent_id,
                    "remote_path": remote_path,
                    "error": "agent reported success but no file was uploaded to Hub",
                }
            hub_sha = str(ug.get("sha256") or "").lower()
            agent_sha = str(res.get("sha256") or "").strip().lower()
            if agent_sha and hub_sha and agent_sha != hub_sha:
                self.delete_staged_file(staged_file_id)
                return {
                    "ok": False,
                    "target": ag.name,
                    "agent_id": ag.agent_id,
                    "remote_path": remote_path,
                    "error": f"sha256 mismatch during agent upload: agent={agent_sha}, hub={hub_sha}",
                }
            return {
                "ok": True,
                "target": ag.name,
                "agent_id": ag.agent_id,
                "remote_path": remote_path,
                "file_id": staged_file_id,
                "filename": grant["filename"],
                "size_bytes": int(ug.get("size_bytes") or 0),
                "sha256": hub_sha,
            }
        finally:
            self.delete_upload_grant(grant_id)

    def push_staged_file(
        self,
        file_id: str,
        target: str,
        remote_path: str,
        chmod: str = "",
        timeout_seconds: int = 120,
        keep_staged: bool = False,
    ) -> dict[str, Any]:
        if self.readonly:
            return {
                "ok": False,
                "readonly_blocked": True,
                "error": "[READONLY MODE] file upload is disabled while Hub is in readonly mode. Switch Hub to read-write mode in Web Console first.",
            }
        remote_path = (remote_path or "").strip()
        if not remote_path:
            return {"ok": False, "error": "remote_path is required"}
        if not file_id:
            return {"ok": False, "error": "file_id is required"}

        ag, err = self.resolve_target(target)
        if err or ag is None:
            return {"ok": False, "error": err or "target not found"}

        timeout_s = max(10, min(600, int(timeout_seconds or 120)))
        grant = self.create_download_grant(file_id, ag.agent_id, ttl_seconds=timeout_s + 60)
        if grant is None:
            return {"ok": False, "error": f"staged file '{file_id}' not found or expired"}

        payload = {
            "file_id": file_id,
            "download_token": grant["download_token"],
            "remote_path": remote_path,
            "sha256": grant["sha256"],
            "size_bytes": grant["size_bytes"],
            "chmod": (chmod or "").strip(),
            "timeout_seconds": timeout_s,
        }
        try:
            res = self.dispatch_task(ag, "fetch_file", payload, wait_timeout=timeout_s + 15.0)
            out = {
                "target": ag.name,
                "agent_id": ag.agent_id,
                "file_id": file_id,
                "remote_path": remote_path,
                "sha256": grant["sha256"],
                "size_bytes": grant["size_bytes"],
                **res,
            }
            return out
        finally:
            if not keep_staged:
                self.delete_staged_file(file_id)


MCP_TOOLS = [
    {
        "name": "create_join_command",
        "description": (
            "Generate a short-lived or long-lived (permanent) join code and one-line wget/curl (Linux) "
            "and PowerShell (Windows) commands to run on a TKE container, Linux server, or Windows machine "
            "so it connects to this Hub."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Optional logical target name override. If omitted, K8s Pod suffixes are stripped automatically.",
                },
                "permanent": {
                    "type": "boolean",
                    "description": (
                        "Generate a long-lived permanent code: no expiration, no agent idle auto-exit, "
                        "unlimited uses, persisted across Hub restarts, invalidated only by manual revocation."
                    ),
                    "default": False,
                },
                "ttl_minutes": {
                    "type": "integer",
                    "description": "Code validity window in minutes (default 10; set 0 for never-expiring).",
                    "default": 10,
                },
                "idle_minutes": {
                    "type": "integer",
                    "description": "Auto-exit idle timeout for the remote agent in minutes (default 30; set 0 to disable idle auto-exit).",
                    "default": 30,
                },
                "max_uses": {
                    "type": "integer",
                    "description": "How many containers/servers may register with this code (default 1; set 0 for unlimited uses until manually revoked).",
                    "default": 1,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_targets",
        "description": (
            "List connected TKE containers, Linux servers, and Windows machines currently registered with the Hub, "
            "including whether each target has a saved environment profile (has_profile, profile_summary)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_offline": {
                    "type": "boolean",
                    "description": "Whether to include recently disconnected/offline targets.",
                    "default": False,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "exec_cmd",
        "description": (
            "Execute a shell command on a connected target (POSIX /bin/sh on Linux, PowerShell on Windows). "
            "If the target has a saved environment profile (has_profile=true), call get_target_profile first before running write/restart commands."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Logical target name or agent_id."},
                "cmd": {"type": "string", "description": "Shell command to execute."},
                "timeout_seconds": {
                    "type": "integer",
                    "description": "Execution timeout in seconds (1-120, default 30).",
                    "default": 30,
                },
                "cwd": {"type": "string", "description": "Optional working directory."},
                "max_bytes": {
                    "type": "integer",
                    "description": "Maximum combined stdout/stderr bytes returned (default 32768).",
                    "default": 32768,
                },
                "grep": {
                    "type": "string",
                    "description": "Optional substring filter applied to stdout/stderr lines on the remote target before returning.",
                },
                "tail_lines": {
                    "type": "integer",
                    "description": "Optional number of trailing lines to keep from stdout/stderr on the remote target (1-5000).",
                },
            },
            "required": ["target", "cmd"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_file",
        "description": "Read logs or config files from a connected target with optional tail, line range, or grep filter.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Logical target name or agent_id."},
                "path": {"type": "string", "description": "Absolute or cwd-relative file path on the target."},
                "tail_lines": {
                    "type": "integer",
                    "description": "Number of trailing lines to return when start_line/end_line are omitted (default 200).",
                    "default": 200,
                },
                "start_line": {"type": "integer", "description": "Optional 1-based start line."},
                "end_line": {"type": "integer", "description": "Optional 1-based end line."},
                "grep": {"type": "string", "description": "Optional substring filter applied to lines."},
                "max_bytes": {
                    "type": "integer",
                    "description": "Maximum output bytes returned (default 65536).",
                    "default": 65536,
                },
            },
            "required": ["target", "path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "patch_file",
        "description": "Apply a targeted exact-text replacement to a remote text/config file on a connected target without rewriting the whole file (atomic replace; blocked in readonly mode).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Logical target name or agent_id."},
                "remote_path": {"type": "string", "description": "Path to the existing text file on the target."},
                "old_text": {"type": "string", "description": "Exact existing text to replace (must be non-empty and unique unless replace_all=true)."},
                "new_text": {"type": "string", "description": "Replacement text (empty string deletes old_text)."},
                "replace_all": {
                    "type": "boolean",
                    "description": "Replace all occurrences of old_text instead of requiring a single unique match (default false).",
                    "default": False,
                },
                "create_backup": {
                    "type": "boolean",
                    "description": "Write a .bak backup copy alongside remote_path before replacing (default false).",
                    "default": False,
                },
            },
            "required": ["target", "remote_path", "old_text", "new_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "upload_file",
        "description": "Write or upload a small text/script/config file onto a connected target (for large or binary files, prefer upload_local_file).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Logical target name or agent_id."},
                "remote_path": {"type": "string", "description": "Destination path on the target."},
                "content": {"type": "string", "description": "UTF-8 text or base64-encoded content."},
                "is_base64": {
                    "type": "boolean",
                    "description": "Set true if content is base64 encoded.",
                    "default": False,
                },
                "chmod": {
                    "type": "string",
                    "description": "Optional octal permissions string such as '0755'.",
                },
            },
            "required": ["target", "remote_path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "upload_local_file",
        "description": "Stream-upload a local file directly to a connected target via Hub staging with SHA-256 verification and atomic replacement (supports large and binary files without base64/context overhead; requires local mcp_stdio_bridge.py).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Logical target name or agent_id."},
                "local_path": {"type": "string", "description": "Absolute or relative file path on the local client machine."},
                "remote_path": {"type": "string", "description": "Destination path on the target."},
                "chmod": {
                    "type": "string",
                    "description": "Optional octal permissions string such as '0755'.",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "description": "Transfer timeout in seconds (10-600, default 120).",
                    "default": 120,
                },
            },
            "required": ["target", "local_path", "remote_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "download_remote_file",
        "description": "Stream-download a remote file from a connected target directly to local disk via Hub staging with SHA-256 verification (supports large logs, configs, and binary dumps with zero LLM context overhead; allowed in readonly mode; requires local mcp_stdio_bridge.py).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Logical target name or agent_id."},
                "remote_path": {"type": "string", "description": "Source file path on the connected target."},
                "local_path": {
                    "type": "string",
                    "description": "Optional local destination file or directory path. If omitted, saves into local temp downloads directory automatically.",
                },
                "overwrite": {
                    "type": "boolean",
                    "description": "Overwrite local_path if it already exists (default false).",
                    "default": False,
                },
                "timeout_seconds": {
                    "type": "integer",
                    "description": "Transfer timeout in seconds (10-600, default 120).",
                    "default": 120,
                },
            },
            "required": ["target", "remote_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "push_staged_file",
        "description": "Push a file previously staged via POST /api/admin/stage_file to a connected target with SHA-256 verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string", "description": "Staged file_id returned by /api/admin/stage_file."},
                "target": {"type": "string", "description": "Logical target name or agent_id."},
                "remote_path": {"type": "string", "description": "Destination path on the target."},
                "chmod": {
                    "type": "string",
                    "description": "Optional octal permissions string such as '0755'.",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "description": "Transfer timeout in seconds (10-600, default 120).",
                    "default": 120,
                },
                "keep_staged": {
                    "type": "boolean",
                    "description": "Keep staged file on Hub after transfer so it can be pushed to more targets (default false).",
                    "default": False,
                },
            },
            "required": ["file_id", "target", "remote_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rename_target",
        "description": "Rename an online target to a short, memorable logical name without disconnecting its agent (allowed in readonly mode; remembers hostname -> alias across reconnects by default).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Current target name, agent_id, or unique remote IP."},
                "new_name": {"type": "string", "description": "New short logical name (letters, digits, _, ., -)."},
                "remember": {
                    "type": "boolean",
                    "description": "Remember hostname -> new_name alias for future reconnects and Hub restarts (default true).",
                    "default": True,
                },
            },
            "required": ["target", "new_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "disconnect_target",
        "description": "Gracefully stop the remote agent on a target and clean up its temporary ops-agent-* directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Logical target name or agent_id."},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_join_codes",
        "description": "List generated join codes, their statuses (active/used/expired/revoked), usage counts, remaining TTL, and registered targets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_inactive": {
                    "type": "boolean",
                    "description": "Include used, expired, and revoked codes (default true).",
                    "default": True,
                },
                "status": {
                    "type": "string",
                    "description": "Optional status filter: active, used, expired, or revoked.",
                    "enum": ["", "active", "used", "expired", "revoked"],
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "revoke_join_code",
        "description": "Revoke an active join code immediately so it can no longer be used to register targets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Join code to revoke (6-digit temporary code or long-lived perm_* code)."},
                "disconnect_targets": {
                    "type": "boolean",
                    "description": "Also disconnect online targets that registered using this code (default false).",
                    "default": False,
                },
            },
            "required": ["code"],
            "additionalProperties": False,
        },
    },
    {
        "name": "renew_join_code",
        "description": "Extend the expiration time of an unused, non-revoked temporary join code by 30 minutes (or a specified number of minutes).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Join code to renew."},
                "extend_minutes": {
                    "type": "integer",
                    "description": "Minutes to extend validity by (default 30).",
                    "default": 30,
                },
            },
            "required": ["code"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_target_profile",
        "description": (
            "Read the saved free-form environment profile for a target host/container (project directories, deployment panel/process manager such as Baota/systemd/docker/pm2, dependencies, restart rules, and caveats). "
            "Allowed in readonly mode and persisted across reconnects and Hub restarts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target logical name, agent_id, unique remote IP, or saved host_key.",
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "upsert_target_profile",
        "description": (
            "Save or update the free-form environment profile for a target host/container. "
            "No fixed schema: store any JSON keys/nested objects you find useful (e.g. panel, projects, paths, dependencies, restart_rules, warnings, notes). "
            "Defaults to deep-merge (pass null for a key to remove it). Allowed in readonly mode."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target logical name, agent_id, unique remote IP, or saved host_key.",
                },
                "data": {
                    "type": "object",
                    "description": "Arbitrary JSON object with any keys/structures to remember for this host.",
                },
                "mode": {
                    "type": "string",
                    "description": "'merge' (default, deep-merge into existing profile; null deletes a key) or 'replace' (overwrite whole profile).",
                    "enum": ["merge", "replace"],
                    "default": "merge",
                },
            },
            "required": ["target", "data"],
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_target_profile",
        "description": (
            "Delete specific keys (supports dot-notation paths) from a target's environment profile, or delete the entire profile when keys is omitted. "
            "Allowed in readonly mode."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target logical name, agent_id, unique remote IP, or saved host_key.",
                },
                "keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of top-level keys or dot paths (e.g. ['projects.old-api']) to remove. Omit to delete the whole profile.",
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_hub_update",
        "description": "Check GitHub Releases for a newer version of Ops MCP Hub.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_releases": {
                    "type": "boolean",
                    "description": "Include recent release tags list (default false).",
                    "default": False,
                },
                "tag": {
                    "type": "string",
                    "description": "Optional specific release tag to inspect (e.g. v0.2.0).",
                },
            },
            "additionalProperties": False,
        },
    },
]


def _tool_result(data: Any, is_error: bool = False) -> dict[str, Any]:
    text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _build_join_commands(hub_url: str, code: str, name_override: str, idle_minutes: int) -> dict[str, str]:
    extra = ""
    ps_extra = ""
    if name_override:
        extra += f" --name {name_override}"
        safe_ps_name = name_override.replace('"', "").replace("\r", "").replace("\n", "").replace("'", "''")
        ps_extra += f" -Name '{safe_ps_name}'"
    if idle_minutes != 30:
        extra += f" --idle {idle_minutes}"
        ps_extra += f" -Idle {idle_minutes}"
    wget_cmd = f"wget -qO- {hub_url}/join.sh | sh -s -- --code {code}{extra}"
    curl_cmd = f"curl -fsSL {hub_url}/join.sh | sh -s -- --code {code}{extra}"
    safe_ps_url = hub_url.replace("'", "''")
    safe_ps_code = code.replace("'", "''")
    ps_inner = (
        f"[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072;"
        f"& ([scriptblock]::Create((irm '{safe_ps_url}/join.ps1'))) -Code '{safe_ps_code}'{ps_extra}"
    )
    ps_cmd = f'powershell -NoProfile -ExecutionPolicy Bypass -Command "{ps_inner}"'
    return {"wget": wget_cmd, "curl": curl_cmd, "powershell": ps_cmd}


def _check_profile_guard(
    state: HubState,
    ag: AgentRecord,
    session_id: str,
    source: str,
    action: str,
) -> dict[str, Any] | None:
    """Require MCP sessions to read a target's existing profile once before mutating actions.

    When the saved profile fits within MAX_INLINE_GUARD_PROFILE_BYTES, inline it directly in the
    guard response and mark the profile as read for this session so the LLM can review the rules
    and retry without spending an extra get_target_profile round-trip.
    """
    if source != "mcp":
        return None
    hk = compute_profile_key(ag.hostname, ag.name)
    if not state.has_target_profile(hk):
        return None
    if state.has_session_read_profile(session_id, hk):
        return None
    summary = state.get_profile_summary_by_key(hk)
    prof_data = state.get_profile_data_by_key(hk)
    inlined_profile: dict[str, Any] | None = None
    if prof_data is not None:
        encoded = json.dumps(prof_data, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="replace")
        if len(encoded) <= MAX_INLINE_GUARD_PROFILE_BYTES:
            inlined_profile = prof_data

    if inlined_profile is not None:
        state.mark_session_profile_read(session_id, hk)
        return {
            "ok": False,
            "profile_guard_blocked": True,
            "profile_auto_marked_read": True,
            "target": ag.name,
            "agent_id": ag.agent_id,
            "host_key": hk,
            "profile": inlined_profile,
            "profile_summary": summary,
            "error": (
                f"[PROFILE GUARD] Target '{ag.name}' has a saved environment profile (attached in 'profile' below and marked read for this session). "
                f"Review deployment/restart rules before retrying {action} (or call get_target_profile if needed)."
            ),
        }

    return {
        "ok": False,
        "profile_guard_blocked": True,
        "target": ag.name,
        "agent_id": ag.agent_id,
        "host_key": hk,
        "profile_summary": summary,
        "error": (
            f"[PROFILE GUARD] Target '{ag.name}' has a saved environment profile that has not been read in this session yet. "
            f"Call get_target_profile(target='{ag.name}') first to review deployment/restart rules before running {action}."
            + (f" Summary: {summary}" if summary else "")
        ),
    }


def _apply_exec_output_filters(text: str, grep_text: str, tail_lines: int | None) -> str:
    if not text or (not grep_text and tail_lines is None):
        return text
    lines = text.splitlines(keepends=True)
    if grep_text:
        lines = [ln for ln in lines if grep_text in ln]
    if tail_lines is not None and tail_lines > 0 and len(lines) > tail_lines:
        lines = lines[-tail_lines:]
    return "".join(lines)


def _hub_fallback_patch_file(
    state: HubState,
    ag: AgentRecord,
    remote_path: str,
    old_text: str,
    new_text: str,
    replace_all: bool,
    create_backup: bool,
) -> dict[str, Any]:
    """Fallback patch_file via read_file -> replace in Hub -> upload_file for sh/legacy agents.

    The full file stays strictly between Agent and Hub and never enters LLM context.
    """
    read_res = state.dispatch_task(
        ag,
        "read_file",
        {
            "path": remote_path,
            "start_line": 1,
            "end_line": 1_000_000,
            "max_bytes": 262144,
        },
        wait_timeout=25.0,
    )
    if not read_res.get("ok"):
        return {"ok": False, "error": str(read_res.get("error") or f"failed to read {remote_path}")}
    if read_res.get("truncated"):
        return {
            "ok": False,
            "error": (
                f"file '{remote_path}' exceeds 256KB fallback limit for patch_file on '{ag.runtime}' agent; "
                "use download_remote_file + local edit + upload_local_file instead"
            ),
        }
    content = read_res.get("content")
    if content is None and isinstance(read_res.get("stdout"), str):
        content = read_res["stdout"]
    content_str = str(content or "")

    count = content_str.count(old_text)
    if count == 0:
        return {"ok": False, "error": f"old_text not found in {remote_path}"}
    if count > 1 and not replace_all:
        return {
            "ok": False,
            "error": f"old_text matched {count} times in {remote_path}; provide more context or set replace_all=true",
        }

    if create_backup:
        bak_res = state.dispatch_task(
            ag,
            "upload_file",
            {"remote_path": f"{remote_path}.bak", "content": content_str, "is_base64": False, "chmod": ""},
            wait_timeout=25.0,
        )
        if not bak_res.get("ok"):
            return {"ok": False, "error": f"failed to write backup {remote_path}.bak: {bak_res.get('error', '')}"}

    updated = content_str.replace(old_text, new_text) if replace_all else content_str.replace(old_text, new_text, 1)
    replacements = count if replace_all else 1
    up_res = state.dispatch_task(
        ag,
        "upload_file",
        {"remote_path": remote_path, "content": updated, "is_base64": False, "chmod": ""},
        wait_timeout=25.0,
    )
    if not up_res.get("ok"):
        return {"ok": False, "error": str(up_res.get("error") or f"failed to write {remote_path}")}
    out: dict[str, Any] = {
        "ok": True,
        "remote_path": remote_path,
        "replacements": replacements,
        "bytes_written": len(updated.encode("utf-8", errors="replace")),
        "fallback": True,
    }
    if create_backup:
        out["backup_path"] = f"{remote_path}.bak"
    return out


def call_mcp_tool(
    state: HubState,
    name: str,
    args: dict[str, Any],
    hub_url: str,
    session_id: str = "",
    source: str = "mcp",
) -> dict[str, Any]:
    if name == "create_join_command":
        permanent = _parse_bool_value(args.get("permanent", False))
        try:
            ttl_val = _parse_optional_int(args.get("ttl_minutes"))
            idle_val = _parse_optional_int(args.get("idle_minutes"))
            max_uses_val = _parse_optional_int(args.get("max_uses"))
        except (TypeError, ValueError):
            return _tool_result(
                {"ok": False, "error": "ttl_minutes, idle_minutes, and max_uses must be integers"},
                is_error=True,
            )
        info = state.create_join_code(
            name_override=str(args.get("name") or ""),
            ttl_minutes=ttl_val,
            idle_minutes=idle_val,
            max_uses=max_uses_val,
            permanent=permanent,
        )
        cmds = _build_join_commands(
            hub_url,
            info["code"],
            info["name_override"],
            info["idle_minutes"],
        )
        return _tool_result({**info, "hub_url": hub_url, "commands": cmds})

    if name == "list_targets":
        include_offline = bool(args.get("include_offline", False))
        targets = state.list_targets(include_offline=include_offline)
        mode_info = state.get_mode_status()
        return _tool_result({
            "readonly_mode": mode_info["readonly"],
            "readwrite_remaining_seconds": mode_info["readwrite_remaining_seconds"],
            "count": len(targets),
            "targets": targets,
        })

    if name == "exec_cmd":
        t0 = time.time()
        target = str(args.get("target") or "")
        cmd = str(args.get("cmd") or "")
        cwd = str(args.get("cwd") or "")
        req_meta = {"cmd": cmd, "cwd": cwd}

        ag, err = state.resolve_target(target)
        hk = compute_profile_key(ag.hostname, ag.name) if ag is not None else ""

        deny_reason = validate_command(cmd)
        if deny_reason:
            if ag is not None:
                state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=source,
                    action="exec_cmd",
                    ok=False,
                    status="denied",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": deny_reason},
                )
            return _tool_result({"ok": False, "error": deny_reason}, is_error=True)

        ro_reason = validate_readonly_command(cmd, target_os=ag.os_info if ag is not None else "")
        if state.readonly:
            if ro_reason:
                ro_err = f"[READONLY MODE] {ro_reason}. Switch Hub to read-write mode in Web Console to run write commands."
                if ag is not None:
                    state.record_target_log(
                        host_key=hk,
                        target=ag.name,
                        agent_id=ag.agent_id,
                        source=source,
                        action="exec_cmd",
                        ok=False,
                        status="readonly_blocked",
                        duration_ms=int((time.time() - t0) * 1000),
                        request=req_meta,
                        response={"error": ro_err},
                    )
                return _tool_result(
                    {
                        "ok": False,
                        "readonly_blocked": True,
                        "error": ro_err,
                    },
                    is_error=True,
                )

        if err or ag is None:
            return _tool_result({"ok": False, "error": err}, is_error=True)

        if ro_reason is not None:
            guard_err = _check_profile_guard(state, ag, session_id, source, "exec_cmd")
            if guard_err is not None:
                state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=source,
                    action="exec_cmd",
                    ok=False,
                    status="profile_guard_blocked",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": guard_err["error"]},
                )
                return _tool_result(guard_err, is_error=True)

        timeout_s = max(1, min(120, int(args.get("timeout_seconds", 30))))
        max_bytes = max(512, min(262144, int(args.get("max_bytes", 32768))))
        grep_text = str(args.get("grep") or "")
        tail_lines_val: int | None = None
        if args.get("tail_lines") is not None:
            try:
                tail_lines_val = max(1, min(5000, int(args["tail_lines"])))
            except (TypeError, ValueError):
                return _tool_result({"ok": False, "error": "tail_lines must be an integer"}, is_error=True)
        task_payload: dict[str, Any] = {
            "cmd": cmd,
            "timeout_seconds": timeout_s,
            "cwd": cwd,
            "max_bytes": max_bytes,
        }
        if grep_text:
            task_payload["grep"] = grep_text
            req_meta["grep"] = grep_text
        if tail_lines_val is not None:
            task_payload["tail_lines"] = tail_lines_val
            req_meta["tail_lines"] = tail_lines_val
        res = state.dispatch_task(
            ag,
            "exec_cmd",
            task_payload,
            wait_timeout=timeout_s + 10.0,
        )
        if (grep_text or tail_lines_val is not None) and not res.get("filtered"):
            if isinstance(res.get("stdout"), str) and res["stdout"]:
                res["stdout"] = _apply_exec_output_filters(res["stdout"], grep_text, tail_lines_val)
            if isinstance(res.get("stderr"), str) and res["stderr"]:
                res["stderr"] = _apply_exec_output_filters(res["stderr"], grep_text, tail_lines_val)
            res["filtered"] = True
        is_err = not bool(res.get("ok", False))
        state.record_target_log(
            host_key=hk,
            target=ag.name,
            agent_id=ag.agent_id,
            source=source,
            action="exec_cmd",
            ok=not is_err,
            status="ok" if not is_err else "error",
            duration_ms=int((time.time() - t0) * 1000),
            request=req_meta,
            response={
                "exit_code": res.get("exit_code"),
                "stdout": _truncate_audit_text(res.get("stdout", "")),
                "stderr": _truncate_audit_text(res.get("stderr", "")),
                "error": _truncate_audit_text(res.get("error", "")),
                "truncated": bool(res.get("truncated", False)),
            },
        )
        out_payload: dict[str, Any] = {"target": ag.name, "agent_id": ag.agent_id, **res}
        if source == "mcp" and not is_err and not state.has_target_profile(hk):
            if state.mark_session_profile_hinted(session_id, hk):
                out_payload["profile_hint"] = (
                    "No profile saved for this target yet; call upsert_target_profile once you discover key paths, process manager, or restart rules."
                )
        return _tool_result(out_payload, is_error=is_err)

    if name == "read_file":
        t0 = time.time()
        target = str(args.get("target") or "")
        path = str(args.get("path") or "").strip()
        if not path:
            return _tool_result({"ok": False, "error": "path is required"}, is_error=True)

        ag, err = state.resolve_target(target)
        if err or ag is None:
            return _tool_result({"ok": False, "error": err}, is_error=True)

        payload: dict[str, Any] = {
            "path": path,
            "tail_lines": max(1, min(5000, int(args.get("tail_lines", 200)))),
            "max_bytes": max(512, min(262144, int(args.get("max_bytes", 65536)))),
        }
        if args.get("start_line") is not None:
            payload["start_line"] = int(args["start_line"])
        if args.get("end_line") is not None:
            payload["end_line"] = int(args["end_line"])
        if args.get("grep"):
            payload["grep"] = str(args["grep"])

        res = state.dispatch_task(ag, "read_file", payload, wait_timeout=25.0)
        if "content" not in res and isinstance(res.get("stdout"), str):
            res["content"] = res["stdout"]
        if "path" not in res:
            res["path"] = path
        is_err = not bool(res.get("ok", False))
        hk = compute_profile_key(ag.hostname, ag.name)
        state.record_target_log(
            host_key=hk,
            target=ag.name,
            agent_id=ag.agent_id,
            source=source,
            action="read_file",
            ok=not is_err,
            status="ok" if not is_err else "error",
            duration_ms=int((time.time() - t0) * 1000),
            request={
                "path": path,
                "tail_lines": payload.get("tail_lines"),
                "start_line": payload.get("start_line"),
                "end_line": payload.get("end_line"),
                "grep": payload.get("grep", ""),
            },
            response={
                "total_lines": res.get("total_lines"),
                "returned_lines": res.get("returned_lines"),
                "content": _truncate_audit_text(res.get("content", "")),
                "error": _truncate_audit_text(res.get("error", "")),
                "truncated": bool(res.get("truncated", False)),
            },
        )
        return _tool_result({"target": ag.name, "agent_id": ag.agent_id, **res}, is_error=is_err)

    if name == "patch_file":
        t0 = time.time()
        target = str(args.get("target") or "")
        remote_path = str(args.get("remote_path") or "").strip()
        old_text = args.get("old_text")
        new_text = args.get("new_text")
        replace_all = _parse_bool_value(args.get("replace_all", False))
        create_backup = _parse_bool_value(args.get("create_backup", False))
        old_str = str(old_text) if old_text is not None else ""
        new_str = str(new_text) if new_text is not None else ""
        req_meta = {
            "remote_path": remote_path,
            "old_bytes": len(old_str.encode("utf-8", errors="replace")),
            "new_bytes": len(new_str.encode("utf-8", errors="replace")),
            "replace_all": replace_all,
            "create_backup": create_backup,
        }
        ag, err = state.resolve_target(target)
        hk = compute_profile_key(ag.hostname, ag.name) if ag is not None else ""

        if state.readonly:
            ro_err = "[READONLY MODE] patch_file is disabled while Hub is in readonly mode. Switch Hub to read-write mode in Web Console first."
            if ag is not None:
                state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=source,
                    action="patch_file",
                    ok=False,
                    status="readonly_blocked",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": ro_err},
                )
            return _tool_result(
                {"ok": False, "readonly_blocked": True, "error": ro_err},
                is_error=True,
            )
        if not remote_path:
            return _tool_result({"ok": False, "error": "remote_path is required"}, is_error=True)
        if not old_str:
            return _tool_result({"ok": False, "error": "old_text must be non-empty"}, is_error=True)
        if err or ag is None:
            return _tool_result({"ok": False, "error": err}, is_error=True)

        guard_err = _check_profile_guard(state, ag, session_id, source, "patch_file")
        if guard_err is not None:
            state.record_target_log(
                host_key=hk,
                target=ag.name,
                agent_id=ag.agent_id,
                source=source,
                action="patch_file",
                ok=False,
                status="profile_guard_blocked",
                duration_ms=int((time.time() - t0) * 1000),
                request=req_meta,
                response={"error": guard_err["error"]},
            )
            return _tool_result(guard_err, is_error=True)

        if ag.runtime == "sh":
            res = _hub_fallback_patch_file(state, ag, remote_path, old_str, new_str, replace_all, create_backup)
        else:
            res = state.dispatch_task(
                ag,
                "patch_file",
                {
                    "remote_path": remote_path,
                    "old_text": old_str,
                    "new_text": new_str,
                    "replace_all": replace_all,
                    "create_backup": create_backup,
                },
                wait_timeout=25.0,
            )
            err_low = str(res.get("error") or "").lower()
            if not res.get("ok") and ("unknown action" in err_low or "unsupported action" in err_low):
                res = _hub_fallback_patch_file(state, ag, remote_path, old_str, new_str, replace_all, create_backup)

        is_err = not bool(res.get("ok", False))
        state.record_target_log(
            host_key=hk,
            target=ag.name,
            agent_id=ag.agent_id,
            source=source,
            action="patch_file",
            ok=not is_err,
            status="ok" if not is_err else "error",
            duration_ms=int((time.time() - t0) * 1000),
            request=req_meta,
            response={
                "remote_path": res.get("remote_path", remote_path),
                "replacements": res.get("replacements"),
                "bytes_written": res.get("bytes_written"),
                "backup_path": res.get("backup_path", ""),
                "error": _truncate_audit_text(res.get("error", "")),
            },
        )
        return _tool_result({"target": ag.name, "agent_id": ag.agent_id, **res}, is_error=is_err)

    if name == "upload_file":
        t0 = time.time()
        target = str(args.get("target") or "")
        remote_path = str(args.get("remote_path") or "").strip()
        content_str = str(args.get("content") or "")
        chmod_str = str(args.get("chmod") or "")
        req_meta = {
            "remote_path": remote_path,
            "bytes": len(content_str.encode("utf-8", errors="replace")),
            "is_base64": bool(args.get("is_base64", False)),
            "chmod": chmod_str,
        }
        ag, err = state.resolve_target(target)
        hk = compute_profile_key(ag.hostname, ag.name) if ag is not None else ""

        if state.readonly:
            ro_err = "[READONLY MODE] upload_file is disabled while Hub is in readonly mode. Switch Hub to read-write mode in Web Console first."
            if ag is not None:
                state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=source,
                    action="upload_file",
                    ok=False,
                    status="readonly_blocked",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": ro_err},
                )
            return _tool_result(
                {
                    "ok": False,
                    "readonly_blocked": True,
                    "error": ro_err,
                },
                is_error=True,
            )
        if not remote_path:
            return _tool_result({"ok": False, "error": "remote_path is required"}, is_error=True)

        if err or ag is None:
            return _tool_result({"ok": False, "error": err}, is_error=True)

        guard_err = _check_profile_guard(state, ag, session_id, source, "upload_file")
        if guard_err is not None:
            state.record_target_log(
                host_key=hk,
                target=ag.name,
                agent_id=ag.agent_id,
                source=source,
                action="upload_file",
                ok=False,
                status="profile_guard_blocked",
                duration_ms=int((time.time() - t0) * 1000),
                request=req_meta,
                response={"error": guard_err["error"]},
            )
            return _tool_result(guard_err, is_error=True)

        payload = {
            "remote_path": remote_path,
            "content": content_str,
            "is_base64": bool(args.get("is_base64", False)),
            "chmod": chmod_str,
        }
        res = state.dispatch_task(ag, "upload_file", payload, wait_timeout=25.0)
        is_err = not bool(res.get("ok", False))
        state.record_target_log(
            host_key=hk,
            target=ag.name,
            agent_id=ag.agent_id,
            source=source,
            action="upload_file",
            ok=not is_err,
            status="ok" if not is_err else "error",
            duration_ms=int((time.time() - t0) * 1000),
            request=req_meta,
            response={
                "remote_path": res.get("remote_path", remote_path),
                "bytes_written": res.get("bytes_written"),
                "error": _truncate_audit_text(res.get("error", "")),
            },
        )
        return _tool_result({"target": ag.name, "agent_id": ag.agent_id, **res}, is_error=is_err)

    if name == "upload_local_file":
        return _tool_result(
            {
                "ok": False,
                "error": (
                    "upload_local_file must be invoked via local mcp_stdio_bridge.py so the local file can be "
                    "streamed directly without passing through LLM context. Alternatively, upload via Web Console "
                    "or `curl -H 'Authorization: Bearer <token>' --data-binary @<file> '<hub>/api/admin/upload_stream?target=<target>&remote_path=<path>'`."
                ),
            },
            is_error=True,
        )

    if name == "download_remote_file":
        return _tool_result(
            {
                "ok": False,
                "error": (
                    "download_remote_file must be invoked via local mcp_stdio_bridge.py so the remote file can be "
                    "streamed directly to local disk without passing through LLM context. Alternatively, download via "
                    "`curl -fsSL -H 'Authorization: Bearer <token>' '<hub>/api/admin/download_stream?target=<target>&remote_path=<path>' -o <local_file>`."
                ),
            },
            is_error=True,
        )

    if name == "push_staged_file":
        t0 = time.time()
        target = str(args.get("target") or "")
        remote_path = str(args.get("remote_path") or "").strip()
        file_id = str(args.get("file_id") or "").strip()
        chmod_str = str(args.get("chmod") or "")
        req_meta = {"file_id": file_id, "remote_path": remote_path, "chmod": chmod_str}
        ag, _ = state.resolve_target(target)
        hk = compute_profile_key(ag.hostname, ag.name) if ag is not None else ""
        if ag is not None and not state.readonly:
            guard_err = _check_profile_guard(state, ag, session_id, source, "push_staged_file")
            if guard_err is not None:
                state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=source,
                    action="push_staged_file",
                    ok=False,
                    status="profile_guard_blocked",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": guard_err["error"]},
                )
                return _tool_result(guard_err, is_error=True)

        res = state.push_staged_file(
            file_id=file_id,
            target=target,
            remote_path=remote_path,
            chmod=chmod_str,
            timeout_seconds=int(args.get("timeout_seconds", 120)),
            keep_staged=bool(args.get("keep_staged", False)),
        )
        ok_flag = bool(res.get("ok", False))
        if ag is not None:
            st = "ok" if ok_flag else ("readonly_blocked" if res.get("readonly_blocked") else "error")
            state.record_target_log(
                host_key=hk,
                target=ag.name,
                agent_id=ag.agent_id,
                source=source,
                action="push_staged_file",
                ok=ok_flag,
                status=st,
                duration_ms=int((time.time() - t0) * 1000),
                request=req_meta,
                response={
                    "remote_path": res.get("remote_path", remote_path),
                    "bytes_written": res.get("bytes_written"),
                    "sha256": res.get("sha256", ""),
                    "error": _truncate_audit_text(res.get("error", "")),
                },
            )
        return _tool_result(res, is_error=not ok_flag)

    if name == "get_target_profile":
        t0 = time.time()
        target = str(args.get("target") or "")
        res = state.get_target_profile(target)
        ok_flag = bool(res.get("ok", False))
        if ok_flag and res.get("host_key"):
            state.mark_session_profile_read(session_id, str(res["host_key"]))
            state.record_target_log(
                host_key=str(res["host_key"]),
                target=str(res.get("target") or target),
                agent_id=str(res.get("agent_id") or ""),
                source=source,
                action="get_target_profile",
                ok=True,
                status="ok",
                duration_ms=int((time.time() - t0) * 1000),
                request={"target": target},
                response={
                    "exists": bool(res.get("exists", False)),
                    "summary": res.get("summary", ""),
                },
            )
        return _tool_result(res, is_error=not ok_flag)

    if name == "upsert_target_profile":
        t0 = time.time()
        target = str(args.get("target") or "")
        data_obj = args.get("data")
        mode = str(args.get("mode") or "merge")
        res = state.upsert_target_profile(
            target=target,
            data=data_obj,
            mode=mode,
            updated_by=source or "mcp",
        )
        ok_flag = bool(res.get("ok", False))
        if ok_flag and res.get("host_key"):
            state.mark_session_profile_read(session_id, str(res["host_key"]))
            state.record_target_log(
                host_key=str(res["host_key"]),
                target=str(res.get("target") or target),
                agent_id=str(res.get("agent_id") or ""),
                source=source,
                action="upsert_target_profile",
                ok=True,
                status="ok",
                duration_ms=int((time.time() - t0) * 1000),
                request={
                    "target": target,
                    "mode": mode,
                    "keys": list(data_obj.keys())[:20] if isinstance(data_obj, dict) else [],
                },
                response={
                    "exists": bool(res.get("exists", False)),
                    "summary": res.get("summary", ""),
                },
            )
        return _tool_result(res, is_error=not ok_flag)

    if name == "delete_target_profile":
        t0 = time.time()
        target = str(args.get("target") or "")
        raw_keys = args.get("keys")
        keys_list: list[str] | None = None
        if raw_keys is not None:
            if not isinstance(raw_keys, list):
                return _tool_result({"ok": False, "error": "keys must be an array of strings"}, is_error=True)
            keys_list = [str(k) for k in raw_keys]
        res = state.delete_target_profile(target=target, keys=keys_list)
        ok_flag = bool(res.get("ok", False))
        if ok_flag and res.get("host_key"):
            state.record_target_log(
                host_key=str(res["host_key"]),
                target=str(res.get("target") or target),
                agent_id="",
                source=source,
                action="delete_target_profile",
                ok=True,
                status="ok",
                duration_ms=int((time.time() - t0) * 1000),
                request={"target": target, "keys": keys_list or []},
                response={
                    "deleted": bool(res.get("deleted", False)),
                    "exists": bool(res.get("exists", False)),
                    "removed_keys": res.get("removed_keys", []),
                },
            )
        return _tool_result(res, is_error=not ok_flag)

    if name == "rename_target":
        target = str(args.get("target") or "")
        new_name = str(args.get("new_name") or "")
        remember = _parse_bool_value(args.get("remember", True))
        res = state.rename_target(target, new_name, remember=remember)
        return _tool_result(res, is_error=not bool(res.get("ok", False)))

    if name == "disconnect_target":
        target = str(args.get("target") or "")
        res = state.disconnect_target(target)
        return _tool_result(res, is_error=not bool(res.get("ok", False)))

    if name == "list_join_codes":
        include_inactive = bool(args.get("include_inactive", True))
        status_filter = str(args.get("status") or "")
        res = state.list_join_codes(
            hub_url=hub_url,
            include_inactive=include_inactive,
            status_filter=status_filter,
        )
        return _tool_result(res)

    if name == "revoke_join_code":
        code = str(args.get("code") or "")
        disconnect_targets = _parse_bool_value(args.get("disconnect_targets", False))
        res = state.revoke_join_code(code, disconnect_targets=disconnect_targets)
        return _tool_result(res, is_error=not bool(res.get("ok", False)))

    if name == "renew_join_code":
        code = str(args.get("code") or "")
        extend_minutes = int(args.get("extend_minutes", 30))
        res = state.renew_join_code(code, extend_minutes=extend_minutes)
        if res.get("ok"):
            cmds = _build_join_commands(
                hub_url,
                res["code"],
                res.get("name_override", ""),
                res.get("idle_minutes", 30),
            )
            res = {**res, "hub_url": hub_url, "commands": cmds}
        return _tool_result(res, is_error=not bool(res.get("ok", False)))

    if name == "check_hub_update":
        include_releases = bool(args.get("include_releases", False))
        tag = str(args.get("tag") or "")
        res = state.check_update(tag=tag, include_releases=include_releases)
        return _tool_result(res, is_error=not bool(res.get("ok", False)))

    return _tool_result({"ok": False, "error": f"unknown tool: {name}"}, is_error=True)


_COMPACT_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_COMPACT_PS_CLIXML_PROGRESS_RE = re.compile(
    r'<Objs\s+[^>]*xmlns="http://schemas\.microsoft\.com/powershell/2004/04"[^>]*>'
    r'(?:\s*<Obj\s+S="progress"[\s\S]*?</Obj>\s*)+'
    r'</Objs>'
)

_HUB_COMPACT_TOOL_DESCRIPTIONS: dict[str, str] = {
    "create_join_command": "Generate temporary or permanent join code and Linux/Windows one-line commands.",
    "list_targets": "List targets (os, status, has_profile/profile_summary).",
    "exec_cmd": "Run shell command on target (Linux /bin/sh or Windows PowerShell; supports remote grep/tail_lines; check profile before writes).",
    "read_file": "Read remote file by tail_lines, start_line/end_line, or grep.",
    "patch_file": "Targeted exact-text edit on remote text file (atomic; preferred over upload_file for small edits).",
    "upload_file": "Write/overwrite small remote text/config file (use patch_file for small edits, upload_local_file for large/binary).",
    "upload_local_file": "Stream local file to target with SHA-256 verify (zero context overhead; Bridge only).",
    "download_remote_file": "Stream remote file to local disk with SHA-256 verify (readonly ok; Bridge only).",
    "push_staged_file": "Push Hub-staged file_id to target with SHA-256 verify.",
    "get_target_profile": "Read target's saved environment profile (paths, panel/process manager, restart rules; readonly ok).",
    "upsert_target_profile": "Save or deep-merge free-form JSON host profile (null deletes key; readonly ok).",
    "delete_target_profile": "Delete profile keys (dot-paths) or entire profile (readonly ok).",
    "rename_target": "Rename online target (remembers hostname alias across reconnects).",
    "disconnect_target": "Stop remote agent and clean up temp dir.",
    "list_join_codes": "List join codes with status, uses, TTL, and targets.",
    "revoke_join_code": "Revoke join code immediately (optionally disconnect targets).",
    "renew_join_code": "Extend unused temporary join code TTL (+30m default).",
    "check_hub_update": "Check GitHub Releases for newer Hub version.",
}

_HUB_COMPACT_PARAM_DESCRIPTIONS: dict[str, str] = {
    "target": "Target name, agent_id, or unique IP.",
    "cmd": "Shell command.",
    "cwd": "Working directory.",
    "timeout_seconds": "Timeout seconds.",
    "max_bytes": "Max output bytes.",
    "grep": "Substring line filter.",
    "tail_lines": "Last N lines.",
    "path": "Remote file path.",
    "remote_path": "Remote destination path.",
    "local_path": "Local file path.",
    "start_line": "1-based start line.",
    "end_line": "1-based end line.",
    "old_text": "Exact text to replace (non-empty).",
    "new_text": "Replacement text.",
    "replace_all": "Replace all matches.",
    "create_backup": "Save .bak before write.",
    "content": "UTF-8 or base64 content.",
    "is_base64": "True if content is base64.",
    "chmod": "Octal mode e.g. '0755'.",
    "overwrite": "Overwrite existing local file.",
    "file_id": "Staged file_id.",
    "keep_staged": "Keep staged file after push.",
    "new_name": "New target name.",
    "remember": "Persist hostname alias.",
    "include_offline": "Include offline targets.",
    "include_inactive": "Include used/expired/revoked codes.",
    "status": "Filter: active|used|expired|revoked.",
    "code": "Join code.",
    "disconnect_targets": "Also disconnect targets using this code.",
    "extend_minutes": "Minutes to add.",
    "name": "Optional target name override.",
    "permanent": "Long-lived code (no TTL/idle/use limit).",
    "ttl_minutes": "Validity minutes (0=never).",
    "idle_minutes": "Agent idle auto-exit minutes (0=disable).",
    "max_uses": "Max registrations (0=unlimited).",
    "data": "Free-form JSON object.",
    "mode": "merge (null deletes key) or replace.",
    "keys": "Top-level keys or dot-paths to delete.",
    "include_releases": "Include recent release tags.",
    "tag": "Specific release tag.",
}


def _hub_apply_backspaces(line: str) -> str:
    if "\x08" not in line:
        return line
    buf: list[str] = []
    for ch in line:
        if ch == "\x08":
            if buf:
                buf.pop()
        else:
            buf.append(ch)
    return "".join(buf)


def _hub_clean_terminal_output(text: str) -> str:
    if not text:
        return ""
    cleaned = text.replace("\r\n", "\n")
    cleaned = _COMPACT_ANSI_RE.sub("", cleaned)
    if "#< CLIXML" in cleaned and _COMPACT_PS_CLIXML_PROGRESS_RE.search(cleaned):
        cleaned = _COMPACT_PS_CLIXML_PROGRESS_RE.sub("", cleaned)
        cleaned = re.sub(r"(?m)^#< CLIXML\s*\n?", "", cleaned)

    normalized_lines: list[str] = []
    for line in cleaned.split("\n"):
        if "\r" in line:
            kept = ""
            for part in reversed(line.split("\r")):
                if part != "":
                    kept = part
                    break
            line = kept
        if "\x08" in line:
            line = _hub_apply_backspaces(line)
        normalized_lines.append(line.rstrip(" \t"))

    # Collapse 3+ consecutive empty lines into 1 empty line, and fold 4+ consecutive identical lines
    out_lines: list[str] = []
    blank_run = 0
    idx = 0
    n_lines = len(normalized_lines)
    while idx < n_lines:
        ln = normalized_lines[idx]
        if ln == "":
            blank_run += 1
            if blank_run <= 1:
                out_lines.append("")
            idx += 1
            continue
        blank_run = 0
        run_end = idx + 1
        while run_end < n_lines and normalized_lines[run_end] == ln:
            run_end += 1
        run_len = run_end - idx
        if run_len >= 4:
            out_lines.append(ln)
            out_lines.append(f"... [repeated {run_len - 1} more times]")
        else:
            for _ in range(run_len):
                out_lines.append(ln)
        idx = run_end
    return "\n".join(out_lines)


def _hub_prune_empty(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _hub_prune_empty(v) for k, v in obj.items() if v is not None and v != ""}
    if isinstance(obj, list):
        return [_hub_prune_empty(item) for item in obj]
    return obj


def _hub_compact_json(data: Any) -> str:
    return json.dumps(_hub_prune_empty(data), ensure_ascii=False, separators=(",", ":"))


def _hub_format_compact_tool_text(tool_name: str, data: dict[str, Any]) -> str:
    if tool_name == "exec_cmd":
        stdout_raw = str(data.get("stdout") or "")
        stderr_raw = str(data.get("stderr") or "")
        ok = bool(data.get("ok", False))
        if not ok and not stdout_raw and not stderr_raw:
            return _hub_compact_json(data)
        stdout = _hub_clean_terminal_output(stdout_raw)
        stderr = _hub_clean_terminal_output(stderr_raw)
        if stdout and stderr:
            body = f"{stdout.rstrip(chr(10))}\n--- stderr ---\n{stderr}"
        elif stdout:
            body = stdout
        elif stderr:
            body = f"--- stderr ---\n{stderr}"
        else:
            body = ""
        meta = ["exec_cmd"]
        if data.get("target"):
            meta.append(f"target={data['target']}")
        meta.append(f"ok={'true' if ok else 'false'}")
        if data.get("exit_code") is not None:
            meta.append(f"exit={data['exit_code']}")
        if data.get("truncated"):
            meta.append("truncated=true")
        if data.get("error"):
            meta.append(f"error={str(data['error']).replace(chr(10), ' ')}")
        hint = str(data.get("profile_hint") or "").strip()
        hint_suffix = f"\n[hint: {hint}]" if hint else ""
        header = f"[{' '.join(meta)}]"
        rendered = f"{header}\n{body}" if body else header
        return f"{rendered}{hint_suffix}"

    if tool_name == "read_file":
        ok = bool(data.get("ok", False))
        if not ok and "content" not in data:
            return _hub_compact_json(data)
        content = str(data.get("content") or "")
        meta = ["read_file"]
        if data.get("target"):
            meta.append(f"target={data['target']}")
        if data.get("path"):
            meta.append(f"path={data['path']}")
        start_ln = data.get("start_line")
        end_ln = data.get("end_line")
        ret_ln = data.get("returned_lines")
        tot_ln = data.get("total_lines")
        if start_ln is not None and end_ln is not None and tot_ln is not None:
            meta.append(f"lines={start_ln}-{end_ln}/{tot_ln}")
        elif ret_ln is not None and tot_ln is not None:
            meta.append(f"lines={ret_ln}/{tot_ln}")
        if data.get("truncated"):
            meta.append("truncated=true")
        if data.get("error"):
            meta.append(f"error={str(data['error']).replace(chr(10), ' ')}")
        header = f"[{' '.join(meta)}]"
        return f"{header}\n{content}" if content else header

    if tool_name == "list_targets":
        targets = data.get("targets")
        if not isinstance(targets, list):
            return _hub_compact_json(data)
        ro = bool(data.get("readonly_mode", False))
        hdr = [f"targets count={data.get('count', len(targets))}", f"readonly={'true' if ro else 'false'}"]
        rem = data.get("readwrite_remaining_seconds")
        if not ro and isinstance(rem, (int, float)) and rem > 0:
            hdr.append(f"rw_rem={int(rem)}s")
        lines = [f"[{' '.join(hdr)}]"]
        for t in targets:
            if not isinstance(t, dict):
                continue
            parts = [
                str(t.get("name") or ""),
                str(t.get("status") or ""),
                f"{t.get('os') or ''}/{t.get('arch') or ''}".strip("/"),
            ]
            usr = str(t.get("user") or "")
            rip = str(t.get("remote_ip") or "")
            if usr or rip:
                parts.append(f"{usr}@{rip}".strip("@"))
            if t.get("cwd"):
                parts.append(f"cwd={t['cwd']}")
            if t.get("has_profile"):
                ps = str(t.get("profile_summary") or "")
                parts.append(f"profile={ps}" if ps else "profile=yes")
            lines.append(" | ".join(p for p in parts if p))
        return "\n".join(lines)

    if tool_name in ("create_join_command", "renew_join_code") and isinstance(data.get("commands"), dict):
        cmds = data["commands"]
        hdr = [tool_name, f"code={data.get('code', '')}"]
        if data.get("permanent"):
            hdr.append("permanent=true")
        elif data.get("ttl_minutes") is not None:
            hdr.append(f"ttl={data['ttl_minutes']}m")
        if data.get("name_override"):
            hdr.append(f"name={data['name_override']}")
        lines = [f"[{' '.join(hdr)}]"]
        for key in ("wget", "curl", "powershell"):
            if cmds.get(key):
                lines.append(f"{key}: {cmds[key]}")
        return "\n".join(lines)

    if tool_name == "get_target_profile" and data.get("ok"):
        hdr = ["profile", f"target={data.get('target', '')}", f"exists={'true' if data.get('exists') else 'false'}"]
        if not data.get("exists"):
            return f"[{' '.join(hdr)}]"
        return f"[{' '.join(hdr)}]\n{_hub_compact_json(data.get('data') or {})}"

    return _hub_compact_json(data)


def _compact_mcp_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in tools:
        cloned = dict(item)
        name = str(item.get("name") or "")
        if name in _HUB_COMPACT_TOOL_DESCRIPTIONS:
            cloned["description"] = _HUB_COMPACT_TOOL_DESCRIPTIONS[name]
        schema = item.get("inputSchema")
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            new_schema = dict(schema)
            new_props: dict[str, Any] = {}
            for pname, pdef in schema["properties"].items():
                if isinstance(pdef, dict):
                    pcopy = dict(pdef)
                    if pname in _HUB_COMPACT_PARAM_DESCRIPTIONS:
                        pcopy["description"] = _HUB_COMPACT_PARAM_DESCRIPTIONS[pname]
                    new_props[pname] = pcopy
                else:
                    new_props[pname] = pdef
            new_schema["properties"] = new_props
            cloned["inputSchema"] = new_schema
        out.append(cloned)
    return out


def _compact_instructions(readonly: bool) -> str:
    base = (
        "Ops MCP Hub manages remote Linux/TKE/Windows targets via outbound agents. "
        "Check list_targets (os: Linux /bin/sh vs Windows PowerShell; has_profile). "
        "Always review saved target profiles before writes/restarts and update profiles via upsert_target_profile when discovering deployment details. "
        "Prefer patch_file for small text edits, upload_local_file/download_remote_file for large/binary files, "
        "and combine read-only probes or use grep/tail_lines to minimize round-trips and context."
    )
    if readonly:
        return base + " [READONLY MODE: only read-only exec_cmd/read_file/download_remote_file/profile tools allowed; switch mode in Web Console]"
    return base


def _compact_tool_result(tool_name: str, result: dict[str, Any]) -> dict[str, Any]:
    content = result.get("content")
    if not isinstance(content, list) or not content:
        return result
    first = content[0]
    if not isinstance(first, dict) or first.get("type") != "text":
        return result
    raw_text = first.get("text")
    if not isinstance(raw_text, str):
        return result
    try:
        data = json.loads(raw_text)
    except Exception:
        return result
    if not isinstance(data, dict):
        return result
    new_first = dict(first)
    new_first["text"] = _hub_format_compact_tool_text(tool_name, data)
    new_res = dict(result)
    new_res["content"] = [new_first, *content[1:]]
    return new_res


def handle_jsonrpc(
    state: HubState,
    msg: dict[str, Any],
    hub_url: str,
    protocol_version: str = PROTOCOL_VERSION_STREAMABLE,
    session_id: str = "",
    compact: bool = False,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request or notification and return response or None."""
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if not method:
        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request"},
        }

    # Notifications (no id) or initialized notification
    if req_id is None:
        return None

    if method == "initialize":
        state.reset_session_profile_reads(session_id)
        client_proto = params.get("protocolVersion") or protocol_version
        chosen_proto = client_proto if client_proto in (PROTOCOL_VERSION_STREAMABLE, PROTOCOL_VERSION_SSE, "2025-06-18") else protocol_version
        instructions_text = (
            _compact_instructions(state.readonly)
            if compact
            else (
                "Ops MCP Hub manages remote TKE containers, Linux servers, and Windows machines via outbound agents. "
                "Use create_join_command to generate one-line Linux (wget/curl) and Windows (PowerShell) join commands, "
                "list_join_codes/renew_join_code/revoke_join_code to inspect, extend (+30m), or revoke join codes, "
                "list_targets to inspect online targets (check 'os' for Linux /bin/sh vs Windows PowerShell, and 'has_profile'/'profile_summary' for saved environment notes; target accepts logical name, agent_id, or unique remote IP), "
                "get_target_profile/upsert_target_profile/delete_target_profile to read and maintain free-form per-host environment profiles (project paths, deployment panel/process manager such as Baota/systemd/docker/pm2, dependencies, restart rules, and caveats; ALWAYS call get_target_profile before write/restart commands when has_profile=true, and call upsert_target_profile after discovering or changing host/project deployment details), "
                "rename_target to assign short memorable names to online hosts (remembered across reconnects), "
                "exec_cmd/read_file/patch_file/upload_file/upload_local_file/download_remote_file to troubleshoot or deploy, check_hub_update to check GitHub Releases, "
                "and disconnect_target when finished."
                + (
                    " [READONLY MODE: only read-only diagnostic commands are allowed in exec_cmd and patch_file/upload_file are disabled; profile tools remain available; mode can only be switched in Web Console]"
                    if state.readonly
                    else ""
                )
            )
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": chosen_proto,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                },
                "instructions": instructions_text,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        tools_payload = _compact_mcp_tools(MCP_TOOLS) if compact else MCP_TOOLS
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_payload}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "arguments must be an object"},
            }
        result = call_mcp_tool(state, tool_name, arguments, hub_url, session_id=session_id, source="mcp")
        if compact:
            result = _compact_tool_result(tool_name, result)
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    if method in ("resources/list", "resources/templates/list"):
        key = "resources" if method == "resources/list" else "resourceTemplates"
        return {"jsonrpc": "2.0", "id": req_id, "result": {key: []}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _format_task_line(task: dict[str, Any]) -> str:
    """Encode a task dict into line-oriented key=value format for POSIX sh agent."""
    lines = [
        f"TASK_ID={task['task_id']}",
        f"ACTION={task['action']}",
    ]
    if task["action"] == "exec_cmd":
        lines.append(f"TIMEOUT={int(task.get('timeout_seconds', 30))}")
        lines.append(f"MAX_BYTES={int(task.get('max_bytes', 32768))}")
        lines.append(f"CWD_B64={_b64_encode(str(task.get('cwd') or ''))}")
        lines.append(f"CMD_B64={_b64_encode(str(task.get('cmd') or ''))}")
        if task.get("grep"):
            lines.append(f"GREP_B64={_b64_encode(str(task.get('grep') or ''))}")
        if task.get("tail_lines") is not None:
            lines.append(f"TAIL_LINES={int(task.get('tail_lines') or 0)}")
    elif task["action"] == "read_file":
        lines.append(f"PATH_B64={_b64_encode(str(task.get('path') or ''))}")
        lines.append(f"TAIL_LINES={int(task.get('tail_lines', 200))}")
        lines.append(f"START_LINE={int(task.get('start_line') or 0)}")
        lines.append(f"END_LINE={int(task.get('end_line') or 0)}")
        lines.append(f"MAX_BYTES={int(task.get('max_bytes', 65536))}")
        lines.append(f"GREP_B64={_b64_encode(str(task.get('grep') or ''))}")
    elif task["action"] == "upload_file":
        lines.append(f"REMOTE_PATH_B64={_b64_encode(str(task.get('remote_path') or ''))}")
        content = str(task.get("content") or "")
        if task.get("is_base64"):
            lines.append(f"CONTENT_B64={content}")
        else:
            lines.append(f"CONTENT_B64={_b64_encode(content)}")
        lines.append(f"CHMOD={str(task.get('chmod') or '')}")
    elif task["action"] == "fetch_file":
        lines.append(f"FILE_ID={str(task.get('file_id') or '')}")
        lines.append(f"DOWNLOAD_TOKEN={str(task.get('download_token') or '')}")
        lines.append(f"REMOTE_PATH_B64={_b64_encode(str(task.get('remote_path') or ''))}")
        lines.append(f"SHA256={str(task.get('sha256') or '')}")
        lines.append(f"SIZE_BYTES={int(task.get('size_bytes', 0))}")
        lines.append(f"CHMOD={str(task.get('chmod') or '')}")
        lines.append(f"TIMEOUT={int(task.get('timeout_seconds', 120))}")
    elif task["action"] == "push_file":
        lines.append(f"GRANT_ID={str(task.get('grant_id') or '')}")
        lines.append(f"UPLOAD_TOKEN={str(task.get('upload_token') or '')}")
        lines.append(f"REMOTE_PATH_B64={_b64_encode(str(task.get('remote_path') or ''))}")
        lines.append(f"MAX_BYTES={int(task.get('max_bytes', MAX_STAGED_FILE_BYTES))}")
        lines.append(f"TIMEOUT={int(task.get('timeout_seconds', 120))}")
    return "\n".join(lines) + "\n"


class HubHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"{SERVER_NAME}/{SERVER_VERSION}"

    def log_message(self, format: str, *args: Any) -> None:
        # Keep stdout clean; print concise errors if needed.
        return

    @property
    def state(self) -> HubState:
        return self.server.hub_state  # type: ignore[attr-defined]

    def _bearer_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _resolve_admin_auth(
        self,
        query_params: dict[str, list[str]] | None = None,
        allow_session: bool = True,
    ) -> dict[str, Any] | None:
        tok = self._bearer_token()
        if not tok and query_params:
            tok = (query_params.get("token") or [""])[0].strip()
        if not tok:
            return None
        return self.state.authenticate_admin_credential(tok, allow_session=allow_session)

    def _is_admin_authorized(
        self,
        query_params: dict[str, list[str]] | None = None,
        allow_session: bool = True,
    ) -> bool:
        return self._resolve_admin_auth(query_params=query_params, allow_session=allow_session) is not None

    def _public_hub_url(self) -> str:
        eff_url = self.state.get_effective_public_url()
        if eff_url:
            return eff_url
        default_proto = "https" if getattr(self.server, "tls_enabled", False) else "http"
        proto = self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip()
        if not proto:
            cf_visitor = self.headers.get("CF-Visitor", "").strip()
            if cf_visitor:
                try:
                    vis = json.loads(cf_visitor)
                    if isinstance(vis, dict) and vis.get("scheme") in ("http", "https"):
                        proto = str(vis["scheme"])
                except Exception:
                    pass
        proto = proto or default_proto
        host = (
            self.headers.get("X-Forwarded-Host", "").split(",")[0].strip()
            or self.headers.get("Host", "").strip()
            or f"127.0.0.1:{self.server.server_port}"
        )
        return f"{proto}://{host}"

    def _client_ip(self) -> str:
        cf_ip = self.headers.get("CF-Connecting-IP", "").strip()
        if cf_ip:
            return cf_ip
        xff = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return xff or self.client_address[0]

    def _read_body(self, max_bytes: int = 8 * 1024 * 1024) -> bytes:
        length_hdr = self.headers.get("Content-Length")
        if not length_hdr:
            return b""
        length = int(length_hdr)
        if length <= 0:
            return b""
        if length > max_bytes:
            raise ValueError("request body too large")
        raw = self.rfile.read(length)
        if (self.headers.get("Content-Encoding") or "").strip().lower() == "gzip":
            try:
                raw = gzip.decompress(raw)
            except Exception as exc:
                raise ValueError(f"invalid gzip body: {exc}") from exc
            if len(raw) > max_bytes:
                raise ValueError("decompressed request body too large")
        return raw

    def _is_compact_request(self, qs: dict[str, list[str]] | None = None) -> bool:
        hdr = (self.headers.get("X-Ops-Compact") or "").strip().lower()
        if hdr in ("1", "true", "yes", "on"):
            return True
        if qs:
            qval = (qs.get("compact") or [""])[0].strip().lower()
            if qval in ("1", "true", "yes", "on"):
                return True
        return False

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        try:
            headers_out = dict(extra_headers or {})
            has_ce = any(k.lower() == "content-encoding" for k in headers_out)
            accept_enc = (self.headers.get("Accept-Encoding") or "").lower()
            compressible_ct = content_type.startswith(("application/json", "text/")) and not content_type.startswith("text/event-stream")
            if (
                not has_ce
                and body
                and len(body) >= GZIP_MIN_BYTES
                and compressible_ct
                and "gzip" in accept_enc
            ):
                compressed = gzip.compress(body, compresslevel=5)
                if len(compressed) < len(body):
                    body = compressed
                    headers_out["Content-Encoding"] = "gzip"
                    headers_out["Vary"] = "Accept-Encoding"
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in headers_out.items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    def _send_json(
        self,
        status: int,
        data: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers)

    def _send_text(
        self,
        status: int,
        text: str,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send_bytes(status, text.encode("utf-8"), content_type, extra_headers)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/admin", "/admin/"):
            ui_file = WEB_DIR / "index.html"
            if not ui_file.is_file():
                self._send_text(404, "admin ui not found\n")
                return
            self._send_bytes(200, ui_file.read_bytes(), "text/html; charset=utf-8")
            return

        if path == "/api/auth/status":
            self._send_json(200, self.state.get_public_auth_status())
            return

        if path == "/api/admin/auth/config":
            auth_info = self._resolve_admin_auth(qs)
            if auth_info is None:
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(200, self.state.get_admin_auth_config(auth_info))
            return

        if path == "/api/admin/auth/mcp_token":
            auth_info = self._resolve_admin_auth(qs)
            if auth_info is None:
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(200, {"ok": True, "token": self.state.token})
            return

        if path == "/api/admin/overview":
            auth_info = self._resolve_admin_auth(qs)
            if auth_info is None:
                self._send_json(401, {"error": "unauthorized"})
                return
            ov = self.state.get_overview(self._public_hub_url())
            ov["auth"] = self.state.get_admin_auth_config(auth_info)
            self._send_json(200, ov)
            return

        if path == "/api/admin/codes":
            if not self._is_admin_authorized(qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            inc_raw = (qs.get("include_inactive") or ["true"])[0].strip().lower()
            include_inactive = inc_raw not in ("0", "false", "no")
            status_filter = (qs.get("status") or [""])[0].strip().lower()
            self._send_json(
                200,
                self.state.list_join_codes(
                    hub_url=self._public_hub_url(),
                    include_inactive=include_inactive,
                    status_filter=status_filter,
                ),
            )
            return

        if path == "/api/admin/targets":
            if not self._is_admin_authorized(qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            inc_raw = (qs.get("include_offline") or ["true"])[0].strip().lower()
            include_offline = inc_raw not in ("0", "false", "no")
            targets = self.state.list_targets(include_offline=include_offline)
            mode_info = self.state.get_mode_status()
            self._send_json(200, {
                "readonly_mode": mode_info["readonly"],
                "readwrite_remaining_seconds": mode_info["readwrite_remaining_seconds"],
                "count": len(targets),
                "targets": targets,
            })
            return

        if path == "/api/admin/targets/logs":
            if not self._is_admin_authorized(qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            target = (qs.get("target") or [""])[0].strip()
            source_filter = (qs.get("source") or [""])[0].strip()
            action_filter = (qs.get("action") or [""])[0].strip()
            try:
                limit = int((qs.get("limit") or ["100"])[0])
            except ValueError:
                limit = 100
            res = self.state.get_target_logs(
                target=target,
                limit=limit,
                source=source_filter,
                action=action_filter,
            )
            self._send_json(200 if res.get("ok") else 404, res)
            return

        if path == "/api/admin/targets/profile":
            if not self._is_admin_authorized(qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            target = (qs.get("target") or [""])[0].strip()
            res = self.state.get_target_profile(target)
            self._send_json(200 if res.get("ok") else 404, res)
            return

        if path == "/api/admin/update/check":
            if not self._is_admin_authorized(qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            tag = (qs.get("tag") or [""])[0].strip()
            inc_raw = (qs.get("include_releases") or ["false"])[0].strip().lower()
            include_releases = inc_raw in ("1", "true", "yes")
            res = self.state.check_update(tag=tag, include_releases=include_releases)
            self._send_json(200 if res.get("ok") else 502, res)
            return

        if path == "/api/admin/tunnel":
            if not self._is_admin_authorized(qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(200, {
                "ok": True,
                "public_url": self._public_hub_url(),
                "tunnel": self.state.get_tunnel_status(include_logs=True),
            })
            return

        if path == "/health":
            online = len(self.state.list_targets(include_offline=False))
            mode_info = self.state.get_mode_status()
            tunnel_info = self.state.get_tunnel_status(include_logs=False)
            self._send_json(200, {
                "status": "ok",
                "server": SERVER_NAME,
                "version": SERVER_VERSION,
                "tls": bool(getattr(self.server, "tls_enabled", False)),
                "tunnel": {
                    "enabled": bool(tunnel_info.get("enabled", False)),
                    "mode": tunnel_info.get("mode", "off"),
                    "status": tunnel_info.get("status", "disabled"),
                },
                "readonly": mode_info["readonly"],
                "mode": mode_info["mode"],
                "online_targets": online,
            })
            return

        if path == "/join.sh":
            join_file = AGENTS_DIR / "join.sh"
            if not join_file.is_file():
                self._send_text(404, "join.sh not found\n")
                return
            script = join_file.read_text(encoding="utf-8").replace("\r\n", "\n")
            script = script.replace("__HUB_URL__", self._public_hub_url())
            self._send_text(200, script, "text/x-shellscript; charset=utf-8")
            return

        if path == "/join.ps1":
            join_file = AGENTS_DIR / "join.ps1"
            if not join_file.is_file():
                self._send_text(404, "join.ps1 not found\n")
                return
            script = join_file.read_text(encoding="utf-8").replace("\r\n", "\n")
            script = script.replace("__HUB_URL__", self._public_hub_url())
            self._send_text(200, script, "text/plain; charset=utf-8")
            return

        if path.startswith("/dl/"):
            filename = path[len("/dl/"):]
            if filename not in ALLOWED_DOWNLOADS:
                self._send_text(404, "not found\n")
                return
            file_path = AGENTS_DIR / filename
            if not file_path.is_file():
                self._send_text(404, "file missing\n")
                return
            content = file_path.read_text(encoding="utf-8").replace("\r\n", "\n")
            self._send_text(200, content, ALLOWED_DOWNLOADS[filename])
            return

        if path == "/api/agent/poll":
            self._handle_agent_poll(qs)
            return

        if path == "/api/agent/file":
            self._handle_agent_file(qs)
            return

        if path == "/api/admin/download_stream":
            self._handle_admin_download_stream(qs)
            return

        if path == "/mcp":
            if not self._is_admin_authorized(qs, allow_session=False):
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": "Use POST /mcp for Streamable HTTP or GET /sse for Legacy SSE"},
                {"Allow": "POST, DELETE"},
            )
            return

        if path == "/sse":
            self._handle_sse_connect(qs)
            return

        self._send_json(404, {"error": "not found"})

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/mcp":
            if not self._is_admin_authorized(allow_session=False):
                self._send_json(401, {"error": "unauthorized"})
                return
            sid = self.headers.get("Mcp-Session-Id", "").strip()
            if sid:
                with self.state.lock:
                    self.state.mcp_sessions.pop(sid, None)
            self._send_bytes(204, b"", "application/json")
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/agent/register":
            self._handle_agent_register(qs)
            return

        if path == "/api/agent/result":
            self._handle_agent_result(qs)
            return

        if path == "/api/agent/upload_file":
            self._handle_agent_upload_file(qs)
            return

        if path == "/api/admin/auth/login":
            self._handle_admin_login()
            return

        if path == "/api/admin/auth/logout":
            self._handle_admin_logout()
            return

        if path == "/api/admin/auth/password":
            self._handle_admin_password()
            return

        if path == "/api/admin/auth/revoke_sessions":
            self._handle_admin_revoke_sessions()
            return

        if path == "/api/admin/code":
            self._handle_admin_create_code()
            return

        if path == "/api/admin/codes/revoke":
            self._handle_admin_revoke_code()
            return

        if path == "/api/admin/codes/renew":
            self._handle_admin_renew_code()
            return

        if path == "/api/admin/codes/purge":
            if not self._is_admin_authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            removed = self.state.purge_inactive_codes()
            self._send_json(200, {"ok": True, "removed": removed})
            return

        if path == "/api/admin/update/apply":
            self._handle_admin_apply_update()
            return

        if path == "/api/admin/mode":
            self._handle_admin_set_mode()
            return

        if path == "/api/admin/tunnel/reconnect":
            self._handle_admin_reconnect_tunnel()
            return

        if path == "/api/admin/targets/disconnect":
            self._handle_admin_disconnect_target()
            return

        if path == "/api/admin/targets/rename":
            self._handle_admin_rename_target()
            return

        if path == "/api/admin/targets/purge":
            if not self._is_admin_authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            removed = self.state.purge_offline_targets()
            self._send_json(200, {"ok": True, "removed": removed})
            return

        if path == "/api/admin/exec":
            self._handle_admin_tool("exec_cmd")
            return

        if path == "/api/admin/read_file":
            self._handle_admin_tool("read_file")
            return

        if path == "/api/admin/upload_file":
            self._handle_admin_tool("upload_file")
            return

        if path == "/api/admin/patch_file":
            self._handle_admin_tool("patch_file")
            return

        if path == "/api/admin/stage_file":
            self._handle_admin_stage_file(qs)
            return

        if path == "/api/admin/push_staged_file":
            self._handle_admin_tool("push_staged_file")
            return

        if path == "/api/admin/upload_stream":
            self._handle_admin_upload_stream(qs)
            return

        if path == "/api/admin/direct/negotiate":
            self._handle_admin_direct_negotiate()
            return

        if path == "/api/admin/direct/authorize":
            self._handle_admin_direct_authorize()
            return

        if path == "/api/admin/direct/audit":
            self._handle_admin_direct_audit()
            return

        if path == "/mcp":
            self._handle_mcp_post(qs)
            return

        if path == "/messages":
            self._handle_sse_message(qs)
            return

        self._send_json(404, {"error": "not found"})

    def _read_admin_json(self) -> dict[str, Any] | None:
        if not self._is_admin_authorized():
            self._send_json(401, {"error": "unauthorized"})
            return None
        try:
            body = self._read_body()
            data = json.loads(body.decode("utf-8")) if body else {}
            if not isinstance(data, dict):
                self._send_json(400, {"error": "json body must be an object"})
                return None
            return data
        except Exception as exc:
            self._send_json(400, {"error": f"invalid json: {exc}"})
            return None

    def _handle_admin_login(self) -> None:
        try:
            body = self._read_body(max_bytes=64 * 1024)
            data = json.loads(body.decode("utf-8")) if body else {}
            if not isinstance(data, dict):
                self._send_json(400, {"ok": False, "error": "json body must be an object"})
                return
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
            return

        status, res = self.state.login_admin(
            mode=str(data.get("mode") or ""),
            password=str(data.get("password") or ""),
            token=str(data.get("token") or ""),
            client_ip=self._client_ip(),
        )
        self._send_json(status, res)

    def _handle_admin_logout(self) -> None:
        auth_info = self._resolve_admin_auth()
        if auth_info is None:
            self._send_json(401, {"ok": False, "error": "unauthorized"})
            return
        res = self.state.logout_admin_session(str(auth_info.get("session_hash") or ""))
        self._send_json(200, res)

    def _handle_admin_revoke_sessions(self) -> None:
        auth_info = self._resolve_admin_auth()
        if auth_info is None:
            self._send_json(401, {"ok": False, "error": "unauthorized"})
            return
        res = self.state.revoke_other_admin_sessions(str(auth_info.get("session_hash") or ""))
        self._send_json(200, res)

    def _handle_admin_password(self) -> None:
        auth_info = self._resolve_admin_auth()
        if auth_info is None:
            self._send_json(401, {"ok": False, "error": "unauthorized"})
            return
        try:
            body = self._read_body(max_bytes=64 * 1024)
            data = json.loads(body.decode("utf-8")) if body else {}
            if not isinstance(data, dict):
                self._send_json(400, {"ok": False, "error": "json body must be an object"})
                return
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
            return

        action = str(data.get("action") or "set").strip().lower()
        current_password = str(data.get("current_password") or "")
        if action in ("clear", "disable", "remove"):
            status, res = self.state.clear_admin_password(
                current_password=current_password,
                auth_info=auth_info,
            )
            self._send_json(status, res)
            return
        if action not in ("set", "update", "change"):
            self._send_json(400, {"ok": False, "error": "action must be 'set' or 'clear'"})
            return
        new_password = str(data.get("new_password") or "")
        status, res = self.state.set_admin_password(
            new_password=new_password,
            current_password=current_password,
            auth_info=auth_info,
        )
        self._send_json(status, res)

    def _handle_admin_create_code(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return

        permanent = _parse_bool_value(data.get("permanent", False))
        try:
            ttl_val = _parse_optional_int(data.get("ttl_minutes"))
            idle_val = _parse_optional_int(data.get("idle_minutes"))
            max_uses_val = _parse_optional_int(data.get("max_uses"))
        except (TypeError, ValueError):
            self._send_json(400, {"ok": False, "error": "ttl_minutes, idle_minutes, and max_uses must be integers"})
            return

        info = self.state.create_join_code(
            name_override=str(data.get("name") or ""),
            ttl_minutes=ttl_val,
            idle_minutes=idle_val,
            max_uses=max_uses_val,
            permanent=permanent,
        )
        hub_url = self._public_hub_url()
        cmds = _build_join_commands(hub_url, info["code"], info["name_override"], info["idle_minutes"])
        self._send_json(200, {**info, "hub_url": hub_url, "commands": cmds})

    def _handle_admin_revoke_code(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return
        disconnect_targets = _parse_bool_value(data.get("disconnect_targets", False))
        res = self.state.revoke_join_code(str(data.get("code") or ""), disconnect_targets=disconnect_targets)
        self._send_json(200 if res.get("ok") else 400, res)

    def _handle_admin_renew_code(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return
        try:
            extend_minutes = int(data.get("extend_minutes", 30))
        except (TypeError, ValueError):
            self._send_json(400, {"ok": False, "error": "extend_minutes must be an integer"})
            return
        res = self.state.renew_join_code(str(data.get("code") or ""), extend_minutes=extend_minutes)
        if res.get("ok"):
            hub_url = self._public_hub_url()
            cmds = _build_join_commands(
                hub_url,
                res["code"],
                res.get("name_override", ""),
                res.get("idle_minutes", 30),
            )
            res = {**res, "hub_url": hub_url, "commands": cmds}
        self._send_json(200 if res.get("ok") else 400, res)

    def _handle_admin_apply_update(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return
        tag = str(data.get("tag") or "").strip()
        force = bool(data.get("force", False))
        restart = bool(data.get("restart", True))
        res = self.state.apply_update(tag=tag, force=force)
        if not res.get("ok"):
            self._send_json(500, res)
            return

        if res.get("updated") and restart:
            res = {**res, "restarting": True}
            self._send_json(200, res)

            def _delayed_restart() -> None:
                time.sleep(1.0)
                if hasattr(self.server, "trigger_restart"):
                    self.server.trigger_restart()  # type: ignore[attr-defined]

            threading.Thread(target=_delayed_restart, daemon=True).start()
            return

        res = {**res, "restarting": False}
        self._send_json(200, res)

    def _handle_admin_set_mode(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return

        if "readonly" in data:
            ro_raw = data.get("readonly")
            if isinstance(ro_raw, bool):
                readonly = ro_raw
            elif isinstance(ro_raw, (int, str)):
                s = str(ro_raw).strip().lower()
                if s in ("1", "true", "yes", "on"):
                    readonly = True
                elif s in ("0", "false", "no", "off"):
                    readonly = False
                else:
                    self._send_json(400, {"ok": False, "error": "invalid readonly value"})
                    return
            else:
                self._send_json(400, {"ok": False, "error": "invalid readonly value"})
                return
        elif "mode" in data:
            mode_val = str(data.get("mode") or "").strip().lower()
            if mode_val == "readonly":
                readonly = True
            elif mode_val == "readwrite":
                readonly = False
            else:
                self._send_json(400, {"ok": False, "error": "mode must be 'readonly' or 'readwrite'"})
                return
        else:
            self._send_json(400, {"ok": False, "error": "readonly or mode is required"})
            return

        duration_raw = data.get("duration_minutes")
        duration_minutes: int | None = None
        if duration_raw is not None and str(duration_raw).strip() != "":
            try:
                duration_minutes = int(duration_raw)
            except (TypeError, ValueError):
                self._send_json(400, {"ok": False, "error": "duration_minutes must be an integer"})
                return
            if duration_minutes < 0 or duration_minutes > 1440:
                self._send_json(400, {"ok": False, "error": "duration_minutes must be between 0 and 1440"})
                return

        res = self.state.set_mode(readonly=readonly, duration_minutes=duration_minutes)
        self._send_json(200, res)

    def _handle_admin_disconnect_target(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return
        res = self.state.disconnect_target(str(data.get("target") or ""))
        self._send_json(200 if res.get("ok") else 400, res)

    def _handle_admin_rename_target(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return
        remember = _parse_bool_value(data.get("remember", True))
        res = self.state.rename_target(
            str(data.get("target") or ""),
            str(data.get("new_name") or ""),
            remember=remember,
        )
        self._send_json(200 if res.get("ok") else 400, res)

    def _handle_admin_reconnect_tunnel(self) -> None:
        if not self._is_admin_authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        res = self.state.reconnect_tunnel()
        self._send_json(200 if res.get("ok") else 400, res)

    def _handle_admin_tool(self, tool_name: str) -> None:
        data = self._read_admin_json()
        if data is None:
            return
        tool_res = call_mcp_tool(self.state, tool_name, data, self._public_hub_url(), source="web")
        payload = json.loads(tool_res["content"][0]["text"])
        self._send_json(400 if tool_res.get("isError") else 200, payload)

    def _iter_request_body_chunks(self, max_bytes: int = MAX_STAGED_FILE_BYTES):
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            total = 0
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    raise ValueError("unexpected EOF in chunked body")
                size_str = line.split(b";", 1)[0].strip()
                try:
                    chunk_len = int(size_str, 16)
                except ValueError as exc:
                    raise ValueError(f"invalid chunk size: {size_str!r}") from exc
                if chunk_len == 0:
                    # Consume trailing CRLF / optional trailers
                    while True:
                        trailer = self.rfile.readline(65536)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                remaining = chunk_len
                while remaining > 0:
                    piece = self.rfile.read(min(STREAM_CHUNK_SIZE, remaining))
                    if not piece:
                        raise ValueError("unexpected EOF in chunked body")
                    total += len(piece)
                    if total > max_bytes:
                        raise ValueError(f"file too large (exceeds limit of {max_bytes} bytes)")
                    remaining -= len(piece)
                    yield piece
                # Consume chunk terminating CRLF
                self.rfile.readline(16)
            return

        length_hdr = self.headers.get("Content-Length")
        if length_hdr is None:
            return
        try:
            remaining = int(length_hdr)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if remaining < 0:
            raise ValueError("invalid Content-Length")
        if remaining > max_bytes:
            raise ValueError(f"file too large (exceeds limit of {max_bytes} bytes)")
        while remaining > 0:
            piece = self.rfile.read(min(STREAM_CHUNK_SIZE, remaining))
            if not piece:
                raise ValueError("unexpected EOF while reading upload body")
            remaining -= len(piece)
            yield piece

    def _handle_admin_stage_file(self, qs: dict[str, list[str]]) -> None:
        if not self._is_admin_authorized(qs):
            self._send_json(401, {"ok": False, "error": "unauthorized"}, {"Connection": "close"})
            return
        if self.state.readonly:
            self._send_json(
                400,
                {
                    "ok": False,
                    "readonly_blocked": True,
                    "error": "[READONLY MODE] file upload is disabled while Hub is in readonly mode. Switch Hub to read-write mode in Web Console first.",
                },
                {"Connection": "close"},
            )
            return
        filename = (qs.get("filename") or [""])[0].strip() or (self.headers.get("X-Filename") or "").strip()
        try:
            ttl_s = int((qs.get("ttl_seconds") or [str(STAGED_FILE_TTL_SECONDS)])[0])
        except ValueError:
            ttl_s = STAGED_FILE_TTL_SECONDS
        try:
            res = self.state.stage_file_from_chunks(
                self._iter_request_body_chunks(MAX_STAGED_FILE_BYTES),
                filename=filename,
                max_bytes=MAX_STAGED_FILE_BYTES,
                ttl_seconds=ttl_s,
            )
            self._send_json(200, res)
        except ValueError as exc:
            msg = str(exc)
            status = 413 if "too large" in msg.lower() else 400
            self._send_json(status, {"ok": False, "error": msg}, {"Connection": "close"})
        except Exception as exc:
            self._send_json(500, {"ok": False, "error": str(exc)}, {"Connection": "close"})

    def _handle_admin_upload_stream(self, qs: dict[str, list[str]]) -> None:
        if not self._is_admin_authorized(qs):
            self._send_json(401, {"ok": False, "error": "unauthorized"}, {"Connection": "close"})
            return
        if self.state.readonly:
            self._send_json(
                400,
                {
                    "ok": False,
                    "readonly_blocked": True,
                    "error": "[READONLY MODE] file upload is disabled while Hub is in readonly mode. Switch Hub to read-write mode in Web Console first.",
                },
                {"Connection": "close"},
            )
            return

        target = (qs.get("target") or [""])[0].strip() or (self.headers.get("X-Target") or "").strip()
        remote_path = (qs.get("remote_path") or [""])[0].strip() or (self.headers.get("X-Remote-Path") or "").strip()
        chmod = (qs.get("chmod") or [""])[0].strip() or (self.headers.get("X-Chmod") or "").strip()
        filename = (qs.get("filename") or [""])[0].strip() or (self.headers.get("X-Filename") or "").strip() or os.path.basename(remote_path)
        op_source = (self.headers.get("X-Ops-Source") or "").strip().lower() or "web"
        mcp_sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        t0 = time.time()
        try:
            timeout_s = max(10, min(600, int((qs.get("timeout_seconds") or ["120"])[0])))
        except ValueError:
            timeout_s = 120

        if not remote_path:
            self._send_json(400, {"ok": False, "error": "remote_path is required"}, {"Connection": "close"})
            return

        ag, err = self.state.resolve_target(target)
        if err or ag is None:
            self._send_json(400, {"ok": False, "error": err or "target not found"}, {"Connection": "close"})
            return

        hk = compute_profile_key(ag.hostname, ag.name)
        guard_err = _check_profile_guard(self.state, ag, mcp_sid, op_source, "upload_local_file")
        if guard_err is not None:
            self.state.record_target_log(
                host_key=hk,
                target=ag.name,
                agent_id=ag.agent_id,
                source=op_source,
                action="upload_local_file" if op_source == "mcp" else "upload_stream",
                ok=False,
                status="profile_guard_blocked",
                duration_ms=int((time.time() - t0) * 1000),
                request={"remote_path": remote_path, "filename": filename, "chmod": chmod},
                response={"error": guard_err["error"]},
            )
            self._send_json(400, guard_err, {"Connection": "close"})
            return

        staged: dict[str, Any] | None = None
        try:
            staged = self.state.stage_file_from_chunks(
                self._iter_request_body_chunks(MAX_STAGED_FILE_BYTES),
                filename=filename,
                max_bytes=MAX_STAGED_FILE_BYTES,
                ttl_seconds=max(STAGED_FILE_TTL_SECONDS, timeout_s + 120),
            )
        except ValueError as exc:
            msg = str(exc)
            status = 413 if "too large" in msg.lower() else 400
            self.state.record_target_log(
                host_key=hk,
                target=ag.name,
                agent_id=ag.agent_id,
                source=op_source,
                action="upload_local_file" if op_source == "mcp" else "upload_stream",
                ok=False,
                status="error",
                duration_ms=int((time.time() - t0) * 1000),
                request={"remote_path": remote_path, "filename": filename, "chmod": chmod},
                response={"error": msg},
            )
            self._send_json(status, {"ok": False, "error": msg}, {"Connection": "close"})
            return
        except Exception as exc:
            self.state.record_target_log(
                host_key=hk,
                target=ag.name,
                agent_id=ag.agent_id,
                source=op_source,
                action="upload_local_file" if op_source == "mcp" else "upload_stream",
                ok=False,
                status="error",
                duration_ms=int((time.time() - t0) * 1000),
                request={"remote_path": remote_path, "filename": filename, "chmod": chmod},
                response={"error": str(exc)},
            )
            self._send_json(500, {"ok": False, "error": str(exc)}, {"Connection": "close"})
            return

        res = self.state.push_staged_file(
            file_id=staged["file_id"],
            target=ag.agent_id,
            remote_path=remote_path,
            chmod=chmod,
            timeout_seconds=timeout_s,
            keep_staged=False,
        )
        ok_flag = bool(res.get("ok", False))
        self.state.record_target_log(
            host_key=hk,
            target=ag.name,
            agent_id=ag.agent_id,
            source=op_source,
            action="upload_local_file" if op_source == "mcp" else "upload_stream",
            ok=ok_flag,
            status="ok" if ok_flag else "error",
            duration_ms=int((time.time() - t0) * 1000),
            request={"remote_path": remote_path, "filename": filename, "chmod": chmod, "bytes": staged.get("size_bytes")},
            response={
                "remote_path": res.get("remote_path", remote_path),
                "bytes_written": res.get("bytes_written"),
                "sha256": res.get("sha256", ""),
                "error": _truncate_audit_text(res.get("error", "")),
            },
        )
        self._send_json(200 if ok_flag else 400, res)

    def _handle_agent_file(self, qs: dict[str, list[str]]) -> None:
        agent_id = (qs.get("id") or [""])[0].strip()
        file_id = (qs.get("file_id") or [""])[0].strip()
        dl_token = (qs.get("token") or [""])[0].strip()

        ag = self.state.authenticate_agent(agent_id, self._bearer_token())
        if ag is None:
            self._send_json(401, {"ok": False, "error": "unauthorized"})
            return

        ag.last_poll_at = time.time()
        meta = self.state.verify_download_grant(file_id, agent_id, dl_token)
        if meta is None:
            self._send_json(404, {"ok": False, "error": "staged file not found, expired, or invalid token"})
            return

        disk_path = meta["path"]
        try:
            file_size = os.path.getsize(disk_path)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(file_size))
            self.send_header("X-File-SHA256", meta["sha256"])
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            with open(disk_path, "rb") as fh:
                while True:
                    chunk = fh.read(STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _handle_agent_upload_file(self, qs: dict[str, list[str]]) -> None:
        agent_id = (qs.get("id") or [""])[0].strip()
        grant_id = (qs.get("grant_id") or [""])[0].strip()
        up_token = (qs.get("token") or [""])[0].strip()

        ag = self.state.authenticate_agent(agent_id, self._bearer_token())
        if ag is None:
            self._send_json(401, {"ok": False, "error": "unauthorized"}, {"Connection": "close"})
            return

        ag.last_poll_at = time.time()
        grant = self.state.consume_upload_grant(grant_id, agent_id, up_token)
        if grant is None:
            self._send_json(
                404,
                {"ok": False, "error": "upload grant not found, expired, already used, or invalid token"},
                {"Connection": "close"},
            )
            return

        max_bytes = int(grant.get("max_bytes") or MAX_STAGED_FILE_BYTES)
        filename = str(grant.get("filename") or f"{grant_id}.bin")
        try:
            staged = self.state.stage_file_from_chunks(
                self._iter_request_body_chunks(max_bytes),
                filename=filename,
                max_bytes=max_bytes,
                ttl_seconds=max(STAGED_FILE_TTL_SECONDS, 300),
            )
            self.state.attach_upload_grant_file(
                grant_id=grant_id,
                file_id=staged["file_id"],
                size_bytes=int(staged["size_bytes"]),
                sha256=str(staged["sha256"]),
            )
            self._send_json(200, staged)
        except ValueError as exc:
            msg = str(exc)
            status = 413 if "too large" in msg.lower() else 400
            self._send_json(status, {"ok": False, "error": msg}, {"Connection": "close"})
        except Exception as exc:
            self._send_json(500, {"ok": False, "error": str(exc)}, {"Connection": "close"})

    def _handle_admin_download_stream(self, qs: dict[str, list[str]]) -> None:
        if not self._is_admin_authorized(qs):
            self._send_json(401, {"ok": False, "error": "unauthorized"}, {"Connection": "close"})
            return

        target = (qs.get("target") or [""])[0].strip() or (self.headers.get("X-Target") or "").strip()
        remote_path = (qs.get("remote_path") or [""])[0].strip() or (self.headers.get("X-Remote-Path") or "").strip()
        try:
            timeout_s = max(10, min(600, int((qs.get("timeout_seconds") or ["120"])[0])))
        except ValueError:
            timeout_s = 120
        try:
            raw_max = (qs.get("max_bytes") or [""])[0].strip()
            max_bytes = max(1, min(MAX_STAGED_FILE_BYTES, int(raw_max))) if raw_max else MAX_STAGED_FILE_BYTES
        except ValueError:
            max_bytes = MAX_STAGED_FILE_BYTES

        if not remote_path:
            self._send_json(400, {"ok": False, "error": "remote_path is required"}, {"Connection": "close"})
            return

        op_source = (self.headers.get("X-Ops-Source") or "").strip().lower() or "web"
        t0 = time.time()
        ag_for_log, _ = self.state.resolve_target(target)
        hk_for_log = compute_profile_key(ag_for_log.hostname, ag_for_log.name) if ag_for_log is not None else ""

        pulled = self.state.pull_remote_file(
            target=target,
            remote_path=remote_path,
            timeout_seconds=timeout_s,
            max_bytes=max_bytes,
        )
        if not pulled.get("ok"):
            if ag_for_log is not None:
                self.state.record_target_log(
                    host_key=hk_for_log,
                    target=ag_for_log.name,
                    agent_id=ag_for_log.agent_id,
                    source=op_source,
                    action="download_remote_file" if op_source == "mcp" else "download_stream",
                    ok=False,
                    status="error",
                    duration_ms=int((time.time() - t0) * 1000),
                    request={"remote_path": remote_path},
                    response={"error": _truncate_audit_text(pulled.get("error", ""))},
                )
            self._send_json(400, pulled, {"Connection": "close"})
            return

        file_id = str(pulled["file_id"])
        try:
            meta = self.state.get_staged_file_meta(file_id)
            if meta is None:
                self._send_json(404, {"ok": False, "error": "staged file vanished before download"}, {"Connection": "close"})
                return
            disk_path = meta["path"]
            file_size = os.path.getsize(disk_path)
            if ag_for_log is not None:
                self.state.record_target_log(
                    host_key=hk_for_log,
                    target=ag_for_log.name,
                    agent_id=ag_for_log.agent_id,
                    source=op_source,
                    action="download_remote_file" if op_source == "mcp" else "download_stream",
                    ok=True,
                    status="ok",
                    duration_ms=int((time.time() - t0) * 1000),
                    request={"remote_path": remote_path},
                    response={"bytes": file_size, "sha256": meta.get("sha256", "")},
                )
            safe_filename = quote(str(meta.get("filename") or "download.bin"), safe="._-")
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(file_size))
            self.send_header("Content-Disposition", f'attachment; filename="{safe_filename}"')
            self.send_header("X-File-SHA256", meta["sha256"])
            self.send_header("X-File-Size", str(file_size))
            self.send_header("X-Target", quote(str(pulled.get("target") or ""), safe="._-"))
            self.send_header("X-Agent-Id", str(pulled.get("agent_id") or ""))
            self.send_header("X-Remote-Path", quote(remote_path, safe="/:\\._-"))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            with open(disk_path, "rb") as fh:
                while True:
                    chunk = fh.read(STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.state.delete_staged_file(file_id)

    def _handle_admin_direct_negotiate(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return

        target = str(data.get("target") or "").strip()
        bridge_id = str(data.get("bridge_id") or "").strip()[:64]
        direct_token = str(data.get("direct_token") or "").strip()
        try:
            lease_seconds = max(30, min(1800, int(data.get("lease_seconds") or 300)))
        except (TypeError, ValueError):
            lease_seconds = 300
        try:
            probe_timeout_ms = max(300, min(5000, int(data.get("probe_timeout_ms") or 1200)))
        except (TypeError, ValueError):
            probe_timeout_ms = 1200
        raw_extra = data.get("extra_subnets")
        extra_subnets = [str(x).strip() for x in raw_extra] if isinstance(raw_extra, list) else []

        ag, err = self.state.resolve_target(target)
        if err or ag is None:
            self._send_json(400, {"ok": False, "eligible": False, "connected": False, "error": err or "target not found"})
            return

        if not ag.direct_capable:
            self._send_json(200, {
                "ok": True,
                "eligible": False,
                "connected": False,
                "reason": "agent_not_capable",
                "target": ag.name,
                "agent_id": ag.agent_id,
            })
            return

        bridge_remote_ip = self._client_ip()
        both_loopback = _is_loopback_ip(bridge_remote_ip) and _is_loopback_ip(ag.remote_ip)
        direct_urls = _sanitize_direct_urls(data.get("direct_urls"), allow_loopback=both_loopback)
        bridge_lan_ips = _sanitize_lan_ips(data.get("bridge_lan_ips"), allow_loopback=both_loopback)
        if not bridge_lan_ips and direct_urls:
            extracted_hosts = [urlparse(u).hostname or "" for u in direct_urls]
            bridge_lan_ips = _sanitize_lan_ips(extracted_hosts, allow_loopback=both_loopback)

        same_net, match_reason = _is_same_network(
            bridge_remote_ip=bridge_remote_ip,
            bridge_lan_ips=bridge_lan_ips,
            agent_remote_ip=ag.remote_ip,
            agent_lan_ips=ag.lan_ips,
            extra_subnets=extra_subnets,
        )
        if not same_net:
            self._send_json(200, {
                "ok": True,
                "eligible": False,
                "connected": False,
                "reason": match_reason,
                "target": ag.name,
                "agent_id": ag.agent_id,
            })
            return

        if not direct_urls or len(direct_token) < 16:
            self._send_json(200, {
                "ok": True,
                "eligible": False,
                "connected": False,
                "reason": "invalid_direct_endpoints",
                "target": ag.name,
                "agent_id": ag.agent_id,
            })
            return

        sorted_urls = _sort_direct_urls_for_agent(direct_urls, ag.lan_ips)
        wait_timeout = min(15.0, max(4.0, len(sorted_urls) * (probe_timeout_ms / 1000.0) + 3.0))
        res = self.state.dispatch_task(
            ag,
            "connect_direct",
            {
                "bridge_id": bridge_id,
                "direct_urls": sorted_urls,
                "direct_token": direct_token,
                "lease_seconds": lease_seconds,
                "probe_timeout_ms": probe_timeout_ms,
            },
            wait_timeout=wait_timeout,
        )
        if res.get("ok"):
            self._send_json(200, {
                "ok": True,
                "eligible": True,
                "connected": True,
                "target": ag.name,
                "agent_id": ag.agent_id,
                "hostname": ag.hostname,
                "os": ag.os_info,
                "runtime": ag.runtime,
                "direct_url": str(res.get("direct_url") or ""),
                "match_reason": match_reason,
                "readonly": self.state.readonly,
            })
            return

        self._send_json(200, {
            "ok": True,
            "eligible": True,
            "connected": False,
            "reason": str(res.get("error") or "direct_unreachable"),
            "target": ag.name,
            "agent_id": ag.agent_id,
            "match_reason": match_reason,
        })

    def _handle_admin_direct_authorize(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return

        t0 = time.time()
        action = str(data.get("action") or "").strip()
        target = str(data.get("target") or "").strip()
        agent_id = str(data.get("agent_id") or "").strip()
        mcp_sid = str(data.get("session_id") or "").strip() or (self.headers.get("Mcp-Session-Id") or "").strip()
        op_source = (self.headers.get("X-Ops-Source") or "").strip().lower() or "mcp"

        ag: AgentRecord | None = None
        err: str | None = None
        if agent_id:
            with self.state.lock:
                cand = self.state.agents.get(agent_id)
                if cand is not None and not cand.disconnected and cand.is_online(self.state.offline_after):
                    ag = cand
        if ag is None and target:
            ag, err = self.state.resolve_target(target)
        if ag is None:
            self._send_json(200, {
                "ok": False,
                "allowed": False,
                "error_payload": {"ok": False, "error": err or "target is offline or not found"},
            })
            return

        hk = compute_profile_key(ag.hostname, ag.name)

        if action == "exec_cmd":
            cmd = str(data.get("cmd") or "")
            cwd = str(data.get("cwd") or "")
            req_meta = {"cmd": cmd, "cwd": cwd, "transport": "lan_direct"}
            deny_reason = validate_command(cmd)
            if deny_reason:
                self.state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=op_source,
                    action="exec_cmd",
                    ok=False,
                    status="denied",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": deny_reason},
                )
                self._send_json(200, {
                    "ok": True,
                    "allowed": False,
                    "error_payload": {"ok": False, "error": deny_reason},
                })
                return

            ro_reason = validate_readonly_command(cmd, target_os=ag.os_info)
            if self.state.readonly and ro_reason:
                ro_err = f"[READONLY MODE] {ro_reason}. Switch Hub to read-write mode in Web Console to run write commands."
                self.state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=op_source,
                    action="exec_cmd",
                    ok=False,
                    status="readonly_blocked",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": ro_err},
                )
                self._send_json(200, {
                    "ok": True,
                    "allowed": False,
                    "error_payload": {"ok": False, "readonly_blocked": True, "error": ro_err},
                })
                return

            if ro_reason is not None:
                guard_err = _check_profile_guard(self.state, ag, mcp_sid, op_source, "exec_cmd")
                if guard_err is not None:
                    self.state.record_target_log(
                        host_key=hk,
                        target=ag.name,
                        agent_id=ag.agent_id,
                        source=op_source,
                        action="exec_cmd",
                        ok=False,
                        status="profile_guard_blocked",
                        duration_ms=int((time.time() - t0) * 1000),
                        request=req_meta,
                        response={"error": guard_err["error"]},
                    )
                    self._send_json(200, {
                        "ok": True,
                        "allowed": False,
                        "error_payload": guard_err,
                    })
                    return

        elif action in ("patch_file", "upload_file", "upload_local_file"):
            remote_path = str(data.get("remote_path") or "").strip()
            req_meta = {"remote_path": remote_path, "transport": "lan_direct"}
            if self.state.readonly:
                if action == "patch_file":
                    ro_err = "[READONLY MODE] patch_file is disabled while Hub is in readonly mode. Switch Hub to read-write mode in Web Console first."
                elif action == "upload_file":
                    ro_err = "[READONLY MODE] upload_file is disabled while Hub is in readonly mode. Switch Hub to read-write mode in Web Console first."
                else:
                    ro_err = "[READONLY MODE] file upload is disabled while Hub is in readonly mode. Switch Hub to read-write mode in Web Console first."
                self.state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=op_source,
                    action=action,
                    ok=False,
                    status="readonly_blocked",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": ro_err},
                )
                self._send_json(200, {
                    "ok": True,
                    "allowed": False,
                    "error_payload": {"ok": False, "readonly_blocked": True, "error": ro_err},
                })
                return

            guard_err = _check_profile_guard(self.state, ag, mcp_sid, op_source, action)
            if guard_err is not None:
                self.state.record_target_log(
                    host_key=hk,
                    target=ag.name,
                    agent_id=ag.agent_id,
                    source=op_source,
                    action=action,
                    ok=False,
                    status="profile_guard_blocked",
                    duration_ms=int((time.time() - t0) * 1000),
                    request=req_meta,
                    response={"error": guard_err["error"]},
                )
                self._send_json(200, {
                    "ok": True,
                    "allowed": False,
                    "error_payload": guard_err,
                })
                return

        elif action not in ("read_file", "download_remote_file"):
            self._send_json(400, {"ok": False, "allowed": False, "error": f"unsupported action: {action}"})
            return

        self._send_json(200, {
            "ok": True,
            "allowed": True,
            "target": ag.name,
            "agent_id": ag.agent_id,
            "os": ag.os_info,
            "readonly": self.state.readonly,
        })

    def _handle_admin_direct_audit(self) -> None:
        data = self._read_admin_json()
        if data is None:
            return

        agent_id = str(data.get("agent_id") or "").strip()
        target = str(data.get("target") or "").strip()
        action = str(data.get("action") or "").strip() or "direct_op"
        ok_flag = bool(data.get("ok", False))
        status_str = str(data.get("status") or ("ok" if ok_flag else "error")).strip()
        try:
            duration_ms = max(0, int(data.get("duration_ms") or 0))
        except (TypeError, ValueError):
            duration_ms = 0
        mcp_sid = str(data.get("session_id") or "").strip() or (self.headers.get("Mcp-Session-Id") or "").strip()
        op_source = (self.headers.get("X-Ops-Source") or "").strip().lower() or "mcp"

        ag: AgentRecord | None = None
        if agent_id:
            with self.state.lock:
                ag = self.state.agents.get(agent_id)
        if ag is None and target:
            ag, _ = self.state.resolve_target(target)
        if ag is None:
            self._send_json(200, {"ok": True, "recorded": False})
            return

        with self.state.lock:
            ag.last_task_at = time.time()

        hk = compute_profile_key(ag.hostname, ag.name)
        raw_req = data.get("request")
        req_dict = dict(raw_req) if isinstance(raw_req, dict) else {}
        req_dict["transport"] = "lan_direct"

        raw_resp = data.get("response")
        resp_dict: dict[str, Any] = {}
        if isinstance(raw_resp, dict):
            for k, v in raw_resp.items():
                if isinstance(v, str) and k in ("stdout", "stderr", "content", "error"):
                    resp_dict[k] = _truncate_audit_text(v)
                else:
                    resp_dict[k] = v

        self.state.record_target_log(
            host_key=hk,
            target=ag.name,
            agent_id=ag.agent_id,
            source=op_source,
            action=action,
            ok=ok_flag,
            status=status_str,
            duration_ms=duration_ms,
            request=req_dict,
            response=resp_dict,
        )

        out: dict[str, Any] = {"ok": True, "recorded": True}
        if action == "exec_cmd" and op_source == "mcp" and ok_flag and not self.state.has_target_profile(hk):
            if self.state.mark_session_profile_hinted(mcp_sid, hk):
                out["profile_hint"] = (
                    "No profile saved for this target yet; call upsert_target_profile once you discover key paths, process manager, or restart rules."
                )
        self._send_json(200, out)

    def _handle_agent_register(self, qs: dict[str, list[str]]) -> None:
        proto = (qs.get("proto") or ["json"])[0].strip().lower()
        try:
            body = self._read_body()
        except ValueError as exc:
            self._send_text(413, str(exc))
            return

        if proto == "line":
            kv = _parse_line_kv(body)
            code = kv.get("code", "")
            hostname = kv.get("hostname", "")
            explicit_name = kv.get("name", "")
            os_info = kv.get("os", "")
            arch = kv.get("arch", "")
            runtime = kv.get("runtime", "sh")
            cwd = _b64_decode(kv.get("cwd_b64", "")) or kv.get("cwd", "/")
            user = kv.get("user", "")
            idle_raw = kv.get("idle_minutes", "").strip()
            idle_minutes = int(idle_raw) if idle_raw.isdigit() else None
            lan_ips_raw: Any = kv.get("lan_ips", "")
            direct_capable = _parse_bool_value(kv.get("direct_capable", False))
        else:
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
                return
            code = str(data.get("code") or "")
            hostname = str(data.get("hostname") or "")
            explicit_name = str(data.get("name") or "")
            os_info = str(data.get("os") or "")
            arch = str(data.get("arch") or "")
            runtime = str(data.get("runtime") or "unknown")
            cwd = str(data.get("cwd") or "/")
            user = str(data.get("user") or "")
            idle_val = data.get("idle_minutes")
            try:
                idle_minutes = _parse_optional_int(idle_val)
            except (TypeError, ValueError):
                idle_minutes = None
            lan_ips_raw = data.get("lan_ips")
            direct_capable = _parse_bool_value(data.get("direct_capable", False))

        client_ip = self._client_ip()
        rec, err = self.state.register_agent(
            code=code,
            hostname=hostname,
            explicit_name=explicit_name,
            os_info=os_info,
            arch=arch,
            runtime=runtime,
            cwd=cwd,
            user=user,
            remote_ip=client_ip,
            idle_minutes=idle_minutes,
            lan_ips=_sanitize_lan_ips(lan_ips_raw, allow_loopback=_is_loopback_ip(client_ip)),
            direct_capable=direct_capable,
        )
        if err or rec is None:
            if proto == "line":
                self._send_text(403, f"STATUS=ERR\nERROR={err}\n")
            else:
                self._send_json(403, {"ok": False, "error": err})
            return

        if proto == "line":
            lines = (
                f"STATUS=OK\n"
                f"AGENT_ID={rec.agent_id}\n"
                f"AGENT_TOKEN={rec.agent_token}\n"
                f"TARGET_NAME={rec.name}\n"
                f"IDLE_MINUTES={rec.idle_minutes}\n"
            )
            self._send_text(200, lines)
        else:
            self._send_json(200, {
                "ok": True,
                "agent_id": rec.agent_id,
                "agent_token": rec.agent_token,
                "target_name": rec.name,
                "idle_minutes": rec.idle_minutes,
            })

    def _handle_agent_poll(self, qs: dict[str, list[str]]) -> None:
        agent_id = (qs.get("id") or [""])[0].strip()
        proto = (qs.get("proto") or ["json"])[0].strip().lower()
        wait_raw = (qs.get("wait") or ["25"])[0].strip()
        try:
            wait_sec = max(0, min(30, int(wait_raw)))
        except ValueError:
            wait_sec = 25

        ag = self.state.authenticate_agent(agent_id, self._bearer_token())
        if ag is None:
            if proto == "line":
                self._send_text(401, "STATUS=UNAUTHORIZED\n")
            else:
                self._send_json(401, {"ok": False, "error": "unauthorized"})
            return

        self.state.touch_agent_poll(ag, self._client_ip())
        if getattr(self.server, "_stop_sse", False):
            if proto == "line":
                self._send_text(503, "STATUS=SHUTTING_DOWN\n")
            else:
                self._send_json(503, {"ok": False, "error": "hub shutting down"})
            return
        task: dict[str, Any] | None = None
        try:
            task = ag.task_queue.get(timeout=wait_sec)
        except queue.Empty:
            task = None

        now = time.time()
        ag.last_poll_at = now
        ag.last_seen_at = now
        if ag.disconnected:
            if proto == "line":
                self._send_text(410, "STATUS=DISCONNECTED\n")
            else:
                self._send_json(410, {"ok": False, "error": "disconnected"})
            return

        if task is None:
            if getattr(self.server, "_stop_sse", False):
                if proto == "line":
                    self._send_text(503, "STATUS=SHUTTING_DOWN\n")
                else:
                    self._send_json(503, {"ok": False, "error": "hub shutting down"})
                return
            if proto == "line":
                self._send_text(204, "")
            else:
                self._send_bytes(204, b"", "application/json")
            return

        if proto == "line":
            self._send_text(200, _format_task_line(task))
        else:
            self._send_json(200, {"ok": True, "task": task})

    def _handle_agent_result(self, qs: dict[str, list[str]]) -> None:
        proto = (qs.get("proto") or ["json"])[0].strip().lower()
        try:
            body = self._read_body()
        except ValueError as exc:
            self._send_text(413, str(exc))
            return

        if proto == "line":
            agent_id = (qs.get("id") or [""])[0].strip()
            task_id = (qs.get("task_id") or [""])[0].strip()
            ag = self.state.authenticate_agent(agent_id, self._bearer_token())
            if ag is None:
                self._send_text(401, "STATUS=UNAUTHORIZED\n")
                return
            self.state.touch_agent_poll(ag, self._client_ip())
            kv = _parse_line_kv(body)
            exit_code_raw = kv.get("EXIT_CODE", "0")
            try:
                exit_code = int(exit_code_raw)
            except ValueError:
                exit_code = 1
            err_text = _b64_decode(kv.get("ERROR_B64", ""))
            stdout_text = _b64_decode(kv.get("STDOUT_B64", ""))
            stderr_text = _b64_decode(kv.get("STDERR_B64", ""))
            truncated = kv.get("TRUNCATED", "0") in ("1", "true", "yes")
            ok_val = kv.get("OK", "")
            ok = (ok_val in ("1", "true", "yes")) if ok_val else (not err_text and exit_code == 0)
            result = {
                "ok": ok,
                "exit_code": exit_code,
                "stdout": stdout_text,
                "stderr": stderr_text,
                "truncated": truncated,
            }
            if err_text:
                result["error"] = err_text
            self.state.submit_task_result(ag, task_id, result)
            self._send_text(200, "STATUS=OK\n")
            return

        try:
            data = json.loads(body.decode("utf-8")) if body else {}
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
            return

        agent_id = str(data.get("agent_id") or "")
        task_id = str(data.get("task_id") or "")
        ag = self.state.authenticate_agent(agent_id, self._bearer_token())
        if ag is None:
            self._send_json(401, {"ok": False, "error": "unauthorized"})
            return
        self.state.touch_agent_poll(ag, self._client_ip())
        result = data.get("result")
        if not isinstance(result, dict):
            result = {"ok": False, "error": "missing result payload"}
        self.state.submit_task_result(ag, task_id, result)
        self._send_json(200, {"ok": True})

    def _handle_mcp_post(self, qs: dict[str, list[str]] | None = None) -> None:
        if not self._is_admin_authorized(allow_session=False):
            self._send_json(401, {"error": "unauthorized"})
            return
        try:
            body = self._read_body()
            payload = json.loads(body.decode("utf-8")) if body else {}
        except Exception as exc:
            self._send_json(
                400,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
            )
            return

        hub_url = self._public_hub_url()
        session_id = self.headers.get("Mcp-Session-Id", "").strip()
        compact = self._is_compact_request(qs)
        extra_headers: dict[str, str] = {}

        if isinstance(payload, list):
            responses = []
            for item in payload:
                if isinstance(item, dict):
                    if item.get("method") == "initialize" and not session_id:
                        session_id = f"mcp_{secrets.token_hex(8)}"
                        with self.state.lock:
                            self.state.mcp_sessions[session_id] = {"created_at": time.time()}
                        extra_headers["Mcp-Session-Id"] = session_id
                    resp = handle_jsonrpc(
                        self.state,
                        item,
                        hub_url,
                        PROTOCOL_VERSION_STREAMABLE,
                        session_id=session_id,
                        compact=compact,
                    )
                    if resp is not None:
                        responses.append(resp)
            if not responses:
                self._send_bytes(202, b"", "application/json", extra_headers)
            else:
                self._send_json(200, responses, extra_headers)
            return

        if not isinstance(payload, dict):
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            return

        if payload.get("method") == "initialize":
            session_id = f"mcp_{secrets.token_hex(8)}"
            with self.state.lock:
                self.state.mcp_sessions[session_id] = {"created_at": time.time()}
            extra_headers["Mcp-Session-Id"] = session_id
        elif session_id:
            extra_headers["Mcp-Session-Id"] = session_id

        resp = handle_jsonrpc(
            self.state,
            payload,
            hub_url,
            PROTOCOL_VERSION_STREAMABLE,
            session_id=session_id,
            compact=compact,
        )
        if resp is None:
            self._send_bytes(202, b"", "application/json", extra_headers)
            return
        self._send_json(200, resp, extra_headers)

    def _handle_sse_connect(self, qs: dict[str, list[str]]) -> None:
        if not self._is_admin_authorized(qs, allow_session=False):
            self._send_json(401, {"error": "unauthorized"})
            return

        session_id = f"sse_{secrets.token_hex(8)}"
        ev_queue: queue.Queue[tuple[str, str]] = queue.Queue()
        with self.state.lock:
            self.state.sse_sessions[session_id] = ev_queue

        token_param = (qs.get("token") or [""])[0].strip()
        endpoint_url = f"/messages?session_id={session_id}"
        if token_param:
            endpoint_url += f"&token={token_param}"
        if self._is_compact_request(qs):
            endpoint_url += "&compact=1"

        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            initial = f"event: endpoint\ndata: {endpoint_url}\n\n".encode("utf-8")
            self.wfile.write(initial)
            self.wfile.flush()

            while not getattr(self.server, "_stop_sse", False):
                try:
                    event_name, data_str = ev_queue.get(timeout=15)
                    frame = f"event: {event_name}\ndata: {data_str}\n\n".encode("utf-8")
                    self.wfile.write(frame)
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with self.state.lock:
                self.state.sse_sessions.pop(session_id, None)

    def _handle_sse_message(self, qs: dict[str, list[str]]) -> None:
        if not self._is_admin_authorized(qs, allow_session=False):
            self._send_json(401, {"error": "unauthorized"})
            return
        session_id = (qs.get("session_id") or [""])[0].strip()
        with self.state.lock:
            ev_queue = self.state.sse_sessions.get(session_id)
        if ev_queue is None:
            self._send_json(404, {"error": "unknown sse session"})
            return

        try:
            body = self._read_body()
            payload = json.loads(body.decode("utf-8")) if body else {}
        except Exception as exc:
            self._send_json(400, {"error": f"invalid json: {exc}"})
            return

        hub_url = self._public_hub_url()
        compact = self._is_compact_request(qs)
        if isinstance(payload, dict):
            resp = handle_jsonrpc(self.state, payload, hub_url, PROTOCOL_VERSION_SSE, session_id=session_id, compact=compact)
            if resp is not None:
                ev_queue.put(("message", json.dumps(resp, ensure_ascii=False)))
        elif isinstance(payload, list):
            for item in payload:
                if isinstance(item, dict):
                    resp = handle_jsonrpc(self.state, item, hub_url, PROTOCOL_VERSION_SSE, session_id=session_id, compact=compact)
                    if resp is not None:
                        ev_queue.put(("message", json.dumps(resp, ensure_ascii=False)))

        self._send_bytes(202, b"", "application/json")


class OpsHubServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        hub_state: HubState,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.hub_state = hub_state
        self.ssl_context = ssl_context
        self.tls_enabled = ssl_context is not None
        self.hub_state.tls_enabled = self.tls_enabled
        self._stop_sse = False
        self.restart_hook: Any = None
        super().__init__(server_address, HubHTTPHandler)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        if self.ssl_context is not None:
            tls_sock = None
            try:
                request.settimeout(15.0)
                tls_sock = self.ssl_context.wrap_socket(
                    request,
                    server_side=True,
                    do_handshake_on_connect=False,
                )
                tls_sock.do_handshake()
                tls_sock.settimeout(None)
                request = tls_sock
            except (ssl.SSLError, OSError):
                self.shutdown_request(tls_sock or request)
                return
        super().process_request_thread(request, client_address)

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, ssl.SSLError)):
            return
        super().handle_error(request, client_address)

    def shutdown(self) -> None:
        self._stop_sse = True
        mgr = self.hub_state.tunnel_manager
        if mgr is not None:
            try:
                mgr.stop()
            except Exception:
                pass
        super().shutdown()
        with self.hub_state.lock:
            has_persistent = False
            for ag in self.hub_state.agents.values():
                if ag.persistent and not ag.disconnected:
                    has_persistent = True
                try:
                    ag.task_queue.put_nowait(None)  # type: ignore[arg-type]
                except Exception:
                    pass
            if has_persistent:
                self.hub_state._save_persisted_agents_locked()

    def server_close(self) -> None:
        self.hub_state.cleanup_staging_dir()
        super().server_close()

    def trigger_restart(self) -> None:
        if self.restart_hook is not None:
            self.restart_hook()
            return
        self.shutdown()
        self.server_close()
        if os.name != "nt" and os.environ.get("INVOCATION_ID"):
            os._exit(0)
        elif os.name != "nt":
            os.execv(sys.executable, [sys.executable, *sys.argv])
        else:
            subprocess.Popen([sys.executable, *sys.argv], close_fds=True)
            os._exit(0)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Ops MCP Hub server")
    parser.add_argument("--host", default=os.environ.get("MCP_HUB_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HUB_PORT", "8787")))
    parser.add_argument("--token", default=os.environ.get("MCP_HUB_TOKEN", ""))
    parser.add_argument(
        "--admin-password",
        default=os.environ.get("MCP_HUB_ADMIN_PASSWORD", ""),
        help="Optional initial Web Console admin password (can also be configured/changed in Web Console).",
    )
    parser.add_argument(
        "--auth-file",
        default=os.environ.get("MCP_HUB_AUTH_FILE", ""),
        help="Path to JSON file for persisting Web Console admin password and sessions (default: <hub_dir>/.admin_auth.json; set 'off' to disable).",
    )
    parser.add_argument("--public-url", default=os.environ.get("MCP_HUB_PUBLIC_URL", ""))
    parser.add_argument(
        "--tls-cert",
        default=os.environ.get("MCP_HUB_TLS_CERT", ""),
        help="Path to PEM TLS certificate (or fullchain/combined cert+key PEM) to serve native HTTPS.",
    )
    parser.add_argument(
        "--tls-key",
        default=os.environ.get("MCP_HUB_TLS_KEY", ""),
        help="Path to PEM TLS private key (optional if private key is bundled inside --tls-cert).",
    )
    parser.add_argument(
        "--tls-client-ca",
        default=os.environ.get("MCP_HUB_TLS_CLIENT_CA", ""),
        help="Optional CA certificate PEM to require client certificate verification (e.g. Cloudflare Authenticated Origin Pulls).",
    )
    parser.add_argument(
        "--tls-self-signed",
        action="store_true",
        default=False,
        help="Auto-generate and reuse a self-signed TLS certificate (ideal for Cloudflare Full SSL mode).",
    )
    parser.add_argument(
        "--tls-dir",
        default=os.environ.get("MCP_HUB_TLS_DIR", ""),
        help="Directory to store auto-generated self-signed TLS files (default: <hub_dir>/.tls).",
    )
    parser.add_argument(
        "--cf-tunnel",
        default=os.environ.get("MCP_HUB_CF_TUNNEL", ""),
        help="Enable built-in Cloudflare Tunnel ('off', 'quick', 'token', or 'config').",
    )
    parser.add_argument(
        "--cf-tunnel-token",
        default=os.environ.get("MCP_HUB_CF_TUNNEL_TOKEN", ""),
        help="Cloudflare Zero Trust Tunnel Token (passed securely to cloudflared via TUNNEL_TOKEN env).",
    )
    parser.add_argument(
        "--cf-tunnel-config",
        default=os.environ.get("MCP_HUB_CF_TUNNEL_CONFIG", ""),
        help="Path to locally-managed cloudflared config.yml (for browser-authorized 'config' mode).",
    )
    parser.add_argument(
        "--cf-tunnel-bin",
        default=os.environ.get("MCP_HUB_CF_TUNNEL_BIN", ""),
        help="Optional explicit path to cloudflared executable.",
    )
    parser.add_argument(
        "--cf-tunnel-protocol",
        default=os.environ.get("MCP_HUB_CF_TUNNEL_PROTOCOL", "auto"),
        help="Cloudflare Tunnel transport protocol: auto (default), http2 (recommended when UDP/QUIC is blocked), or quic.",
    )
    parser.add_argument(
        "--cf-tunnel-edge-ip-version",
        default=os.environ.get("MCP_HUB_CF_TUNNEL_EDGE_IP_VERSION", "auto"),
        help="Cloudflare Tunnel edge IP version: auto (default), 4, or 6.",
    )
    parser.add_argument(
        "--cf-tunnel-url",
        default=os.environ.get("MCP_HUB_CF_TUNNEL_URL", ""),
        help="Optional local origin URL override for Quick Tunnel (default: auto-detected local Hub URL).",
    )
    parser.add_argument(
        "--cf-tunnel-no-tls-verify",
        action="store_true",
        default=False,
        help="Pass --no-tls-verify to cloudflared Quick Tunnel (auto-enabled when local Hub uses native TLS).",
    )
    parser.add_argument(
        "--readonly",
        action="store_true",
        default=False,
        help="Start Hub in readonly mode (default unless --readwrite or MCP_HUB_READONLY=0).",
    )
    parser.add_argument(
        "--readwrite",
        action="store_true",
        default=False,
        help="Start Hub in read-write mode (overrides default readonly).",
    )
    parser.add_argument(
        "--static-join-key",
        default=os.environ.get("MCP_HUB_STATIC_JOIN_KEY", ""),
        help="Optional reusable join key (disabled by default).",
    )
    parser.add_argument(
        "--codes-file",
        default=os.environ.get("MCP_HUB_CODES_FILE", ""),
        help="Path to JSON file for persisting permanent join codes across restarts (default: <hub_dir>/.join_codes.json; set 'off' to disable).",
    )
    parser.add_argument(
        "--agents-file",
        default=os.environ.get("MCP_HUB_AGENTS_FILE", ""),
        help="Path to JSON file for persisting long-lived agent sessions across restarts (default: <hub_dir>/.agents.json; set 'off' to disable).",
    )
    parser.add_argument(
        "--profiles-file",
        default=os.environ.get("MCP_HUB_PROFILES_FILE", ""),
        help="Path to JSON file for persisting target environment profiles across restarts (default: <hub_dir>/.target_profiles.json; set 'off' to disable).",
    )
    parser.add_argument(
        "--offline-after",
        type=int,
        default=int(os.environ.get("MCP_HUB_OFFLINE_AFTER", "45")),
        help="Seconds without poll before marking a target offline (default 45).",
    )
    parser.add_argument(
        "--github-repo",
        default=os.environ.get("MCP_HUB_GITHUB_REPO", DEFAULT_GITHUB_REPO),
        help="GitHub owner/repo used for release checks and one-click updates.",
    )
    parser.add_argument(
        "--github-token",
        default=os.environ.get("MCP_HUB_GITHUB_TOKEN", ""),
        help="Optional GitHub token for release API rate limits or private repos.",
    )
    parser.add_argument(
        "--check-update",
        action="store_true",
        help="Check GitHub Releases for a newer version and exit.",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Update Ops MCP Hub from GitHub Releases and exit.",
    )
    parser.add_argument(
        "--target-version",
        default="",
        help="Specific release tag to check or install (e.g. v0.2.0).",
    )
    parser.add_argument(
        "--force-update",
        action="store_true",
        help="Force re-installing even if current version matches latest release.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    args = parse_args(argv)

    if args.check_update:
        try:
            info = fetch_release_info(
                repo=args.github_repo,
                tag=args.target_version,
                github_token=args.github_token,
                include_releases=True,
            )
            print(f"[{SERVER_NAME}] Current version: v{info['current_version']}")
            print(f"[{SERVER_NAME}] GitHub repo:     {info['repo']}")
            print(f"[{SERVER_NAME}] Latest release:  {info['tag_name']} ({info['published_at'] or '-'})")
            print(f"[{SERVER_NAME}] Update status:   {'UPDATE AVAILABLE' if info['has_update'] else 'UP TO DATE'}")
            if info.get("html_url"):
                print(f"[{SERVER_NAME}] Release URL:     {info['html_url']}")
            if info.get("release_notes"):
                print("--- Release Notes ---")
                print(info["release_notes"])
            return 0
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Check update failed: {exc}\n")
            return 1

    if args.update:
        try:
            res = apply_release_update(
                repo=args.github_repo,
                tag=args.target_version,
                target_dir=BASE_DIR,
                github_token=args.github_token,
                force=args.force_update,
            )
            if not res.get("updated"):
                print(f"[{SERVER_NAME}] Already up to date (v{res.get('current_version')}, latest {res.get('tag_name')}).")
                return 0
            print(f"[{SERVER_NAME}] Updated from v{res['previous_version']} to {res['tag_name']} ({len(res['updated_files'])} files).")
            if os.name != "nt" and os.geteuid() == 0 and shutil.which("systemctl"):
                chk = subprocess.run(["systemctl", "is-active", "--quiet", "ops-mcp-hub"], check=False)
                if chk.returncode == 0:
                    print(f"[{SERVER_NAME}] Restarting systemd service ops-mcp-hub...")
                    subprocess.run(["systemctl", "restart", "ops-mcp-hub"], check=False)
            return 0
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] Update failed: {exc}\n")
            return 1

    token = args.token.strip()
    generated = False
    if not token:
        token = secrets.token_hex(16)
        generated = True

    if args.readwrite:
        initial_readonly = False
    elif args.readonly:
        initial_readonly = True
    else:
        initial_readonly = _env_bool("MCP_HUB_READONLY", True)

    tls_cert = args.tls_cert.strip()
    tls_key = args.tls_key.strip()
    tls_client_ca = args.tls_client_ca.strip()
    use_self_signed = bool(args.tls_self_signed or _env_bool("MCP_HUB_TLS_SELF_SIGNED", False))
    tls_mode_desc = "OFF"

    try:
        if not tls_cert and not tls_key and use_self_signed:
            tls_dir = Path(args.tls_dir.strip()) if args.tls_dir.strip() else (BASE_DIR / ".tls")
            tls_cert, tls_key = ensure_self_signed_cert(
                tls_dir=tls_dir,
                public_url=args.public_url,
                host=args.host,
            )
            tls_mode_desc = f"ON (self-signed: {tls_cert})"
        elif tls_cert or tls_key or tls_client_ca:
            tls_mode_desc = f"ON (cert: {tls_cert})"

        ssl_ctx = build_ssl_context(
            tls_cert=tls_cert,
            tls_key=tls_key,
            tls_client_ca=tls_client_ca,
        )
    except Exception as exc:
        sys.stderr.write(f"[{SERVER_NAME}] TLS configuration error: {exc}\n")
        return 1

    try:
        cf_token = args.cf_tunnel_token.strip()
        cf_config = args.cf_tunnel_config.strip()
        cf_mode = normalize_cf_tunnel_mode(args.cf_tunnel, cf_token, cf_config)
        cf_protocol = normalize_cf_tunnel_protocol(args.cf_tunnel_protocol)
        cf_edge_ip = normalize_cf_tunnel_edge_ip(args.cf_tunnel_edge_ip_version)
        cf_no_tls_verify = bool(args.cf_tunnel_no_tls_verify or _env_bool("MCP_HUB_CF_TUNNEL_NO_TLS_VERIFY", False))
    except Exception as exc:
        sys.stderr.write(f"[{SERVER_NAME}] Cloudflare Tunnel configuration error: {exc}\n")
        return 1

    codes_file_arg = args.codes_file.strip()
    if codes_file_arg.lower() in ("off", "none", "disabled", "0", "false"):
        codes_file_path: Path | None = None
    elif codes_file_arg:
        codes_file_path = Path(codes_file_arg)
    else:
        codes_file_path = BASE_DIR / ".join_codes.json"

    agents_file_arg = args.agents_file.strip()
    if agents_file_arg.lower() in ("off", "none", "disabled", "0", "false"):
        agents_file_path: Path | None = None
    elif agents_file_arg:
        agents_file_path = Path(agents_file_arg)
    else:
        agents_file_path = BASE_DIR / ".agents.json"

    profiles_file_arg = args.profiles_file.strip()
    if profiles_file_arg.lower() in ("off", "none", "disabled", "0", "false"):
        profiles_file_path: Path | None = None
    elif profiles_file_arg:
        profiles_file_path = Path(profiles_file_arg)
    else:
        profiles_file_path = BASE_DIR / ".target_profiles.json"

    auth_file_arg = args.auth_file.strip()
    if auth_file_arg.lower() in ("off", "none", "disabled", "0", "false"):
        auth_file_path: Path | None = None
    elif auth_file_arg:
        auth_file_path = Path(auth_file_arg)
    else:
        auth_file_path = BASE_DIR / ".admin_auth.json"

    state = HubState(
        token=token,
        public_url=args.public_url,
        readonly=initial_readonly,
        static_join_key=args.static_join_key,
        offline_after=args.offline_after,
        github_repo=args.github_repo,
        github_token=args.github_token,
        tls_enabled=ssl_ctx is not None,
        codes_file=codes_file_path,
        agents_file=agents_file_path,
        profiles_file=profiles_file_path,
        admin_password=args.admin_password,
        auth_file=auth_file_path,
    )
    server = OpsHubServer((args.host, args.port), state, ssl_context=ssl_ctx)
    actual_port = server.server_address[1]
    scheme = "https" if ssl_ctx is not None else "http"

    tunnel_manager: CloudflareTunnelManager | None = None
    if cf_mode != "off":
        local_connect_host = args.host if args.host not in ("0.0.0.0", "::", "*", "") else "127.0.0.1"
        if ":" in local_connect_host and not local_connect_host.startswith("["):
            local_connect_host = f"[{local_connect_host}]"
        origin_url = args.cf_tunnel_url.strip() or f"{scheme}://{local_connect_host}:{actual_port}"
        banner_printed = threading.Event()

        def _on_tunnel_url(discovered_url: str) -> None:
            state.set_tunnel_public_url(discovered_url)
            if banner_printed.is_set():
                print(f"[{SERVER_NAME}] Cloudflare Tunnel URL updated: {discovered_url}", flush=True)

        try:
            tunnel_manager = CloudflareTunnelManager(
                mode=cf_mode,
                origin_url=origin_url,
                token=cf_token,
                config_path=cf_config,
                public_url=state.public_url,
                bin_path=args.cf_tunnel_bin.strip(),
                protocol=cf_protocol,
                edge_ip_version=cf_edge_ip,
                no_tls_verify=cf_no_tls_verify or (ssl_ctx is not None),
                on_public_url=_on_tunnel_url,
            )
        except Exception as exc:
            server.server_close()
            sys.stderr.write(f"[{SERVER_NAME}] Cloudflare Tunnel initialization error: {exc}\n")
            return 1

        state.tunnel_manager = tunnel_manager
        print(f"[{SERVER_NAME}] Starting Cloudflare Tunnel (mode={cf_mode}, protocol={cf_protocol})...", flush=True)
        tunnel_manager.start(wait_ready_seconds=8.0 if cf_mode == "quick" else 5.0)
        tunnel_status = tunnel_manager.get_status(include_logs=False)
        if tunnel_status.get("public_url") and not state.public_url:
            state.set_tunnel_public_url(str(tunnel_status["public_url"]))
        banner_printed.set()

    eff_public_url = state.get_effective_public_url()
    display_url = eff_public_url or f"{scheme}://{args.host if args.host != '0.0.0.0' else '<SERVER_IP>'}:{actual_port}"

    print(f"[{SERVER_NAME}] Listening on {scheme}://{args.host}:{actual_port}")
    print(f"[{SERVER_NAME}] Public URL: {display_url}")
    print(f"[{SERVER_NAME}] Web Console:         {display_url}/")
    print(f"[{SERVER_NAME}] MCP Streamable HTTP: {display_url}/mcp")
    print(f"[{SERVER_NAME}] MCP Legacy SSE:      {display_url}/sse")
    print(f"[{SERVER_NAME}] Native TLS:          {tls_mode_desc}")
    if tunnel_manager is not None:
        tst = tunnel_manager.get_status(include_logs=False)
        print(
            f"[{SERVER_NAME}] Cloudflare Tunnel:   ON (mode={tst['mode']}, status={tst['status']}, "
            f"protocol={tst['active_protocol'] or tst['protocol']})"
        )
    else:
        print(f"[{SERVER_NAME}] Cloudflare Tunnel:   OFF")
    print(f"[{SERVER_NAME}] Readonly mode:       {'ON' if state.readonly else 'OFF'}")
    persisted_agents_count = sum(1 for ag in state.agents.values() if ag.persistent)
    if persisted_agents_count:
        print(f"[{SERVER_NAME}] Persisted Agents:    {persisted_agents_count} restored (awaiting heartbeat)")
    auth_pub = state.get_public_auth_status()
    if auth_pub["password_enabled"]:
        print(f"[{SERVER_NAME}] Admin Password:      ON (source={auth_pub['password_source']})")
    else:
        print(f"[{SERVER_NAME}] Admin Password:      OFF (login with MCP_HUB_TOKEN to configure in Web Console)")
    if generated:
        print(f"[{SERVER_NAME}] Generated Bearer Token (set MCP_HUB_TOKEN to persist): {token}")
    else:
        print(f"[{SERVER_NAME}] Using configured Bearer Token (length={len(token)})")
    sys.stdout.flush()

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    if hasattr(signal, "SIGTERM"):
        try:
            signal.signal(signal.SIGTERM, _handle_sigterm)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\n[{SERVER_NAME}] Shutting down...")
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
