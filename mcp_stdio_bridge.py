#!/usr/bin/env python3
"""Stdio-to-Streamable-HTTP MCP bridge for local Antigravity / WorkBuddy clients.

Includes local context-saving optimizations:
1. Auto-spill oversized exec_cmd / read_file outputs to local temp files with head/tail summaries.
2. Unescape exec_cmd / read_file payloads into plain text, strip terminal ANSI/CR noise on exec_cmd,
   and compact JSON for other structured tool results.
3. Filter redundant tools (push_staged_file) and compact tool descriptions on tools/list.
4. Symmetric out-of-band streaming upload (upload_local_file) and download (download_remote_file).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
import gzip
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import queue
import re
import secrets
import shlex
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


USER_AGENT = "ops-mcp-bridge/1.0"
DEFAULT_EXEC_SPILL_BYTES = 6144
DEFAULT_READ_SPILL_BYTES = 10240
DEFAULT_SPILL_TTL_SECONDS = 86400
DEFAULT_SPILL_MAX_FILES = 100
DEFAULT_HEAD_LINES = 15
DEFAULT_TAIL_LINES = 40
DEFAULT_HEAD_MAX_BYTES = 1800
DEFAULT_TAIL_MAX_BYTES = 3200
DEFAULT_SINGLE_LINE_MAX_CHARS = 1000
DEFAULT_SINGLE_LINE_SPILL_CHARS = 2000

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC sequences
    r"|\x1b\[[0-?]*[ -/]*[@-~]"           # CSI sequences
    r"|\x1b[@-Z\\-_]"                     # 2-byte ESC sequences
)
_PS_CLIXML_PROGRESS_RE = re.compile(
    r'<Objs\s+[^>]*xmlns="http://schemas\.microsoft\.com/powershell/2004/04"[^>]*>'
    r'(?:\s*<Obj\s+S="progress"[\s\S]*?</Obj>\s*)+'
    r'</Objs>'
)
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ERROR_LINE_RE = re.compile(r"\b(?:ERROR|FATAL|CRITICAL|Traceback|Exception|panic)\b", re.IGNORECASE)

_CORE_TOOL_NAMES: set[str] = {
    "list_targets",
    "exec_cmd",
    "read_file",
    "patch_file",
    "upload_file",
    "upload_local_file",
    "download_remote_file",
    "get_target_profile",
    "upsert_target_profile",
}

_COMPACT_TOOL_DESCRIPTIONS: dict[str, str] = {
    "create_join_command": "Generate temporary/permanent join code and Linux (wget/curl) + Windows (PowerShell) commands.",
    "list_targets": "List registered targets (os, status, cwd, has_profile/profile_summary).",
    "exec_cmd": "Run shell command on target (Linux /bin/sh or Windows PowerShell; supports remote grep/tail_lines; read profile before writes).",
    "read_file": "Read remote file by tail_lines, start_line/end_line, or grep.",
    "patch_file": "Targeted exact-text edit on remote text file (atomic; preferred over upload_file for small edits).",
    "upload_file": "Write/overwrite small remote text/config file (use patch_file for small edits, upload_local_file for large/binary).",
    "upload_local_file": "Stream local file to target with SHA-256 verify (zero context overhead; large/binary).",
    "download_remote_file": "Stream remote file to local disk with SHA-256 verify (zero context overhead; readonly ok).",
    "get_target_profile": "Read target's saved host profile (paths, panel/process manager, restart rules; readonly ok).",
    "upsert_target_profile": "Save or deep-merge free-form JSON host profile (null deletes key; readonly ok).",
    "delete_target_profile": "Delete profile keys (dot-paths) or entire profile (readonly ok).",
    "rename_target": "Rename online target (remembers hostname alias across reconnects).",
    "disconnect_target": "Stop remote agent and clean up temp ops-agent-* dir.",
    "list_join_codes": "List join codes with status, uses, TTL, and targets.",
    "revoke_join_code": "Revoke join code immediately (optionally disconnect targets).",
    "renew_join_code": "Extend unused temporary join code TTL (+30m default).",
    "check_hub_update": "Check GitHub Releases for newer Hub version.",
}

_COMPACT_PARAM_DESCRIPTIONS: dict[str, str] = {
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


@dataclass
class BridgeConfig:
    raw: bool = False
    exec_spill_bytes: int = DEFAULT_EXEC_SPILL_BYTES
    read_spill_bytes: int = DEFAULT_READ_SPILL_BYTES
    output_dir: str = ""
    download_dir: str = ""
    all_tools: bool = False
    tools_profile: str = "full"
    spill_ttl_seconds: int = DEFAULT_SPILL_TTL_SECONDS
    spill_max_files: int = DEFAULT_SPILL_MAX_FILES
    lan_direct: bool = True
    lan_direct_port: int = 0
    lan_direct_host: str = ""
    lan_direct_subnets: tuple[str, ...] = ()
    lan_direct_lease_seconds: int = 300
    lan_direct_probe_timeout_ms: int = 1200
    lan_direct_cooldown_seconds: int = 300


def _env_truthy(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _default_output_dir() -> str:
    env_val = (os.environ.get("MCP_BRIDGE_OUTPUT_DIR") or "").strip()
    if env_val:
        return os.path.expanduser(env_val)
    return os.path.join(tempfile.gettempdir(), "ops-mcp-outputs")


def _default_download_dir() -> str:
    env_val = (os.environ.get("MCP_BRIDGE_DOWNLOAD_DIR") or "").strip()
    if env_val:
        return os.path.expanduser(env_val)
    return os.path.join(tempfile.gettempdir(), "ops-mcp-downloads")


def _sanitize_name(value: str, fallback: str = "item", max_len: int = 48) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", (value or "").strip()).strip("._-")
    if not cleaned:
        cleaned = fallback
    return cleaned[:max_len]


def _ensure_private_dir(dir_path: str) -> None:
    os.makedirs(dir_path, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(dir_path, 0o700)
        except OSError:
            pass


def _cleanup_old_outputs(output_dir: str, ttl_seconds: int, max_files: int) -> None:
    try:
        entries: list[tuple[float, str]] = []
        now = time.time()
        with os.scandir(output_dir) as it:
            for entry in it:
                if not entry.is_file() or not entry.name.endswith(".log"):
                    continue
                try:
                    st = entry.stat()
                except OSError:
                    continue
                if ttl_seconds > 0 and (now - st.st_mtime) > ttl_seconds:
                    try:
                        os.unlink(entry.path)
                    except OSError:
                        pass
                else:
                    entries.append((st.st_mtime, entry.path))
        if max_files > 0 and len(entries) > max_files:
            entries.sort(key=lambda item: item[0], reverse=True)
            for _, old_path in entries[max_files:]:
                try:
                    os.unlink(old_path)
                except OSError:
                    pass
    except OSError:
        pass


def _write_spilled_output(cfg: BridgeConfig, target: str, tool_name: str, text: str) -> str:
    out_dir = cfg.output_dir or _default_output_dir()
    _ensure_private_dir(out_dir)
    _cleanup_old_outputs(out_dir, cfg.spill_ttl_seconds, cfg.spill_max_files)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = _sanitize_name(target, fallback="target", max_len=36)
    safe_tool = _sanitize_name(tool_name, fallback="tool", max_len=20)
    filename = f"{ts}_{safe_target}_{safe_tool}_{secrets.token_hex(3)}.log"
    full_path = os.path.abspath(os.path.join(out_dir, filename))
    with open(full_path, "w", encoding="utf-8", errors="replace", newline="\n") as fh:
        fh.write(text)
    if os.name != "nt":
        try:
            os.chmod(full_path, 0o600)
        except OSError:
            pass
    return full_path


def _apply_backspaces(line: str) -> str:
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


def _clean_terminal_output(text: str) -> str:
    """Normalize CRLF, strip ANSI/BS/trailing spaces, collapse CR progress bars, blank runs, and repeated lines.

    ONLY apply to exec_cmd stdout/stderr; never apply to read_file content.
    """
    if not text:
        return ""
    cleaned = text.replace("\r\n", "\n")
    cleaned = _ANSI_ESCAPE_RE.sub("", cleaned)
    if "#< CLIXML" in cleaned and _PS_CLIXML_PROGRESS_RE.search(cleaned):
        cleaned = _PS_CLIXML_PROGRESS_RE.sub("", cleaned)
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
            line = _apply_backspaces(line)
        normalized_lines.append(line.rstrip(" \t"))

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


def _has_oversized_single_line(text: str, threshold: int = DEFAULT_SINGLE_LINE_SPILL_CHARS) -> bool:
    if not text or len(text) <= threshold:
        return False
    for line in text.splitlines():
        if len(line) > threshold:
            return True
    return False


def _prune_empty_fields(obj: object) -> object:
    """Remove None and empty-string fields while strictly preserving 0, False, and empty containers."""
    if isinstance(obj, dict):
        result: dict = {}
        for k, v in obj.items():
            if v is None or v == "":
                continue
            result[k] = _prune_empty_fields(v)
        return result
    if isinstance(obj, list):
        return [_prune_empty_fields(item) for item in obj]
    return obj


def _serialize_json(data: object, raw: bool = False) -> str:
    if raw:
        return json.dumps(data, ensure_ascii=False, indent=2)
    return json.dumps(_prune_empty_fields(data), ensure_ascii=False, separators=(",", ":"))


def _truncate_single_line(line: str, max_chars: int = DEFAULT_SINGLE_LINE_MAX_CHARS) -> str:
    if len(line) <= max_chars:
        return line
    return f"{line[:max_chars]} ...[line truncated, total {len(line)} chars]"


def _build_head_tail_summary(
    text: str,
    saved_path: str,
    head_lines: int = DEFAULT_HEAD_LINES,
    tail_lines: int = DEFAULT_TAIL_LINES,
    head_max_bytes: int = DEFAULT_HEAD_MAX_BYTES,
    tail_max_bytes: int = DEFAULT_TAIL_MAX_BYTES,
) -> str:
    total_bytes = len(text.encode("utf-8", errors="replace"))
    lines = text.splitlines()
    total_lines = len(lines)

    # Single giant line (e.g. minified JSON / stack blob without newlines)
    if total_lines <= 1:
        head_chars = min(len(text), 1200)
        tail_chars = min(max(0, len(text) - head_chars), 1200)
        head_part = text[:head_chars]
        tail_part = text[-tail_chars:] if tail_chars > 0 else ""
        omitted_chars = max(0, len(text) - head_chars - tail_chars)
        parts = [
            f"--- head ({head_chars} chars) ---",
            head_part,
            f"--- omitted {omitted_chars} chars ({total_bytes} total bytes); full output saved to: {saved_path} ---",
        ]
        if tail_part:
            parts.extend([f"--- tail ({tail_chars} chars) ---", tail_part])
        return "\n".join(parts)

    kept_head: list[str] = []
    head_bytes = 0
    for idx in range(min(head_lines, total_lines)):
        ln = _truncate_single_line(lines[idx])
        ln_bytes = len(ln.encode("utf-8", errors="replace")) + 1
        if kept_head and head_bytes + ln_bytes > head_max_bytes:
            break
        kept_head.append(ln)
        head_bytes += ln_bytes

    head_count = len(kept_head)
    remaining_start = head_count
    kept_tail_rev: list[str] = []
    tail_bytes = 0
    for idx in range(total_lines - 1, remaining_start - 1, -1):
        if len(kept_tail_rev) >= tail_lines:
            break
        ln = _truncate_single_line(lines[idx])
        ln_bytes = len(ln.encode("utf-8", errors="replace")) + 1
        if kept_tail_rev and tail_bytes + ln_bytes > tail_max_bytes:
            break
        kept_tail_rev.append(ln)
        tail_bytes += ln_bytes

    kept_tail = list(reversed(kept_tail_rev))
    tail_count = len(kept_tail)
    omitted_lines = max(0, total_lines - head_count - tail_count)
    shown_bytes = head_bytes + tail_bytes
    omitted_bytes = max(0, total_bytes - shown_bytes)
    omitted_slice = lines[head_count: total_lines - tail_count] if omitted_lines > 0 else []
    omitted_err_lines = sum(1 for ln in omitted_slice if _ERROR_LINE_RE.search(ln))
    err_note = f", {omitted_err_lines} error lines" if omitted_err_lines > 0 else ""

    parts = [f"--- head ({head_count} lines) ---", "\n".join(kept_head)]
    parts.append(
        f"--- omitted {omitted_lines} lines (~{omitted_bytes} bytes{err_note}); full output saved to: {saved_path} ---"
    )
    if kept_tail:
        parts.extend([f"--- tail ({tail_count} lines) ---", "\n".join(kept_tail)])
    return "\n".join(parts)


def _format_exec_cmd_text(data: dict, cfg: BridgeConfig) -> str:
    stdout_raw = str(data.get("stdout") or "")
    stderr_raw = str(data.get("stderr") or "")
    ok = bool(data.get("ok", False))

    # Preserve compact JSON for pure errors (no command output), keeping programmatic compatibility
    if not ok and not stdout_raw and not stderr_raw:
        return _serialize_json(data, raw=False)

    stdout = _clean_terminal_output(stdout_raw)
    stderr = _clean_terminal_output(stderr_raw)
    if stdout and stderr:
        body = f"{stdout.rstrip(chr(10))}\n--- stderr ---\n{stderr}"
    elif stdout:
        body = stdout
    elif stderr:
        body = f"--- stderr ---\n{stderr}"
    else:
        body = ""

    target = str(data.get("target") or "")
    exit_code = data.get("exit_code")
    meta_parts = ["exec_cmd"]
    if target:
        meta_parts.append(f"target={target}")
    meta_parts.append(f"ok={'true' if ok else 'false'}")
    if exit_code is not None:
        meta_parts.append(f"exit={exit_code}")
    if data.get("truncated"):
        meta_parts.append("truncated=true")
    if data.get("error"):
        meta_parts.append(f"error={str(data['error']).replace(chr(10), ' ')}")

    profile_hint = str(data.get("profile_hint") or "").strip()
    hint_suffix = f"\n[hint: {profile_hint}]" if profile_hint else ""

    body_bytes = len(body.encode("utf-8", errors="replace"))
    if cfg.exec_spill_bytes > 0 and (body_bytes > cfg.exec_spill_bytes or _has_oversized_single_line(body)):
        try:
            saved_path = _write_spilled_output(cfg, target, "exec_cmd", body)
            total_lines = len(body.splitlines())
            meta_parts.extend([
                "spilled=true",
                f"bytes={body_bytes}",
                f"lines={total_lines}",
                f"saved_to={saved_path}",
            ])
            summary = _build_head_tail_summary(body, saved_path)
            return f"[{' '.join(meta_parts)}]\n{summary}{hint_suffix}"
        except OSError:
            pass

    header = f"[{' '.join(meta_parts)}]"
    rendered = f"{header}\n{body}" if body else header
    return f"{rendered}{hint_suffix}"


def _format_read_file_text(data: dict, cfg: BridgeConfig) -> str:
    ok = bool(data.get("ok", False))
    if not ok and "content" not in data:
        return _serialize_json(data, raw=False)

    # Never strip ANSI or control chars from read_file content
    content = str(data.get("content") or "")
    target = str(data.get("target") or "")
    file_path = str(data.get("path") or "")
    start_line = data.get("start_line")
    end_line = data.get("end_line")
    returned_lines = data.get("returned_lines")
    total_lines = data.get("total_lines")

    meta_parts = ["read_file"]
    if target:
        meta_parts.append(f"target={target}")
    if file_path:
        meta_parts.append(f"path={file_path}")
    if start_line is not None and end_line is not None and total_lines is not None:
        meta_parts.append(f"lines={start_line}-{end_line}/{total_lines}")
    elif returned_lines is not None and total_lines is not None:
        meta_parts.append(f"lines={returned_lines}/{total_lines}")
    if data.get("truncated"):
        meta_parts.append("truncated=true")
    if data.get("error"):
        meta_parts.append(f"error={str(data['error']).replace(chr(10), ' ')}")

    content_bytes = len(content.encode("utf-8", errors="replace"))
    if cfg.read_spill_bytes > 0 and (content_bytes > cfg.read_spill_bytes or _has_oversized_single_line(content)):
        try:
            saved_path = _write_spilled_output(cfg, target, "read_file", content)
            meta_parts.extend([
                "spilled=true",
                f"bytes={content_bytes}",
                f"saved_to={saved_path}",
            ])
            summary = _build_head_tail_summary(content, saved_path)
            return f"[{' '.join(meta_parts)}]\n{summary}"
        except OSError:
            pass

    header = f"[{' '.join(meta_parts)}]"
    return f"{header}\n{content}" if content else header


def _format_list_targets_text(data: dict) -> str:
    targets = data.get("targets")
    if not isinstance(targets, list):
        return _serialize_json(data, raw=False)
    ro = bool(data.get("readonly_mode", False))
    count = data.get("count", len(targets))
    hdr = [f"targets count={count}", f"readonly={'true' if ro else 'false'}"]
    rem = data.get("readwrite_remaining_seconds")
    if not ro and isinstance(rem, (int, float)) and rem > 0:
        hdr.append(f"rw_rem={int(rem)}s")
    lines = [f"[{' '.join(hdr)}]"]
    for t in targets:
        if not isinstance(t, dict):
            continue
        os_arch = f"{t.get('os') or ''}/{t.get('arch') or ''}".strip("/")
        user_ip = f"{t.get('user') or ''}@{t.get('remote_ip') or ''}".strip("@")
        parts = [
            str(t.get("name") or ""),
            str(t.get("status") or ""),
            os_arch,
            user_ip,
        ]
        if t.get("cwd"):
            parts.append(f"cwd={t['cwd']}")
        if t.get("has_profile"):
            ps = str(t.get("profile_summary") or "")
            parts.append(f"profile={ps}" if ps else "profile=yes")
        lines.append(" | ".join(p for p in parts if p))
    return "\n".join(lines)


def _format_join_command_text(tool_name: str, data: dict) -> str:
    cmds = data.get("commands")
    if not isinstance(cmds, dict):
        return _serialize_json(data, raw=False)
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


def _format_list_join_codes_text(data: dict) -> str:
    codes = data.get("codes")
    if not isinstance(codes, list):
        return _serialize_json(data, raw=False)
    pruned_codes: list[dict] = []
    for item in codes:
        if not isinstance(item, dict):
            continue
        c = dict(item)
        if c.get("status") != "active":
            c.pop("commands", None)
        pruned_codes.append(c)
    compact_data = dict(data)
    compact_data["codes"] = pruned_codes
    return _serialize_json(compact_data, raw=False)


def _format_target_profile_text(data: dict) -> str:
    if not data.get("ok"):
        return _serialize_json(data, raw=False)
    exists = bool(data.get("exists", False))
    hdr = ["profile", f"target={data.get('target', '')}", f"exists={'true' if exists else 'false'}"]
    if not exists:
        return f"[{' '.join(hdr)}]"
    return f"[{' '.join(hdr)}]\n{_serialize_json(data.get('data') or {}, raw=False)}"


def _transform_tool_call_response(tool_name: str, resp: dict, cfg: BridgeConfig) -> dict:
    if cfg.raw:
        return resp
    result = resp.get("result")
    if not isinstance(result, dict):
        return resp
    content = result.get("content")
    if not isinstance(content, list) or not content:
        return resp
    first = content[0]
    if not isinstance(first, dict) or first.get("type") != "text":
        return resp
    raw_text = first.get("text")
    if not isinstance(raw_text, str):
        return resp
    try:
        data = json.loads(raw_text)
    except Exception:
        return resp
    if not isinstance(data, dict):
        return resp

    if tool_name == "exec_cmd":
        new_text = _format_exec_cmd_text(data, cfg)
    elif tool_name == "read_file":
        new_text = _format_read_file_text(data, cfg)
    elif tool_name == "list_targets":
        new_text = _format_list_targets_text(data)
    elif tool_name in ("create_join_command", "renew_join_code"):
        new_text = _format_join_command_text(tool_name, data)
    elif tool_name == "list_join_codes":
        new_text = _format_list_join_codes_text(data)
    elif tool_name == "get_target_profile":
        new_text = _format_target_profile_text(data)
    else:
        new_text = _serialize_json(data, raw=False)

    new_first = dict(first)
    new_first["text"] = new_text
    new_result = dict(result)
    new_result["content"] = [new_first, *content[1:]]
    out = dict(resp)
    out["result"] = new_result
    return out


def _transform_tools_list_response(resp: dict, cfg: BridgeConfig) -> dict:
    if cfg.raw:
        return resp
    result = resp.get("result")
    if not isinstance(result, dict):
        return resp
    tools = result.get("tools")
    if not isinstance(tools, list):
        return resp

    filtered: list[dict] = []
    for item in tools:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not cfg.all_tools:
            if name == "push_staged_file":
                continue
            if cfg.tools_profile == "core" and name not in _CORE_TOOL_NAMES:
                continue
        cloned = dict(item)
        if name in _COMPACT_TOOL_DESCRIPTIONS:
            cloned["description"] = _COMPACT_TOOL_DESCRIPTIONS[name]
        schema = item.get("inputSchema")
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            new_schema = dict(schema)
            new_props: dict = {}
            for pname, pdef in schema["properties"].items():
                if isinstance(pdef, dict):
                    pcopy = dict(pdef)
                    if pname in _COMPACT_PARAM_DESCRIPTIONS:
                        pcopy["description"] = _COMPACT_PARAM_DESCRIPTIONS[pname]
                    new_props[pname] = pcopy
                else:
                    new_props[pname] = pdef
            new_schema["properties"] = new_props
            cloned["inputSchema"] = new_schema
        filtered.append(cloned)

    new_result = dict(result)
    new_result["tools"] = filtered
    out = dict(resp)
    out["result"] = new_result
    return out


def _transform_initialize_response(resp: dict, cfg: BridgeConfig) -> dict:
    if cfg.raw:
        return resp
    result = resp.get("result")
    if not isinstance(result, dict):
        return resp
    instructions = result.get("instructions")
    if not isinstance(instructions, str):
        return resp
    readonly_note = ""
    if "[READONLY MODE:" in instructions:
        readonly_note = " [READONLY MODE: only read-only exec_cmd/read_file/download_remote_file/profile tools allowed; switch in Web Console]"
    compact_instructions = (
        "Ops MCP Hub manages remote Linux/TKE/Windows targets via outbound agents. "
        "Check list_targets (os: Linux /bin/sh vs Windows PowerShell; has_profile). "
        "Always review saved target profiles before writes/restarts and call upsert_target_profile after discovering deployment details. "
        "Prefer patch_file for small edits, upload_local_file/download_remote_file for large/binary files, "
        "and combine read-only probes or use grep/tail_lines to minimize turns. "
        "Large exec_cmd/read_file outputs are saved locally with head/tail summaries."
        + readonly_note
    )
    new_result = dict(result)
    new_result["instructions"] = compact_instructions
    out = dict(resp)
    out["result"] = new_result
    return out


def _write_stdout(msg: dict | list) -> None:
    line = json.dumps(msg, ensure_ascii=False) + "\n"
    data = line.encode("utf-8", errors="replace")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(line)
        sys.stdout.flush()


def _is_jsonrpc_message(data: object) -> bool:
    if isinstance(data, dict):
        return data.get("jsonrpc") == "2.0"
    if isinstance(data, list) and data:
        return all(isinstance(item, dict) and item.get("jsonrpc") == "2.0" for item in data)
    return False


def _mcp_tool_response(req_id: object, data: dict, is_error: bool = False, raw: bool = False) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": _serialize_json(data, raw=raw)}],
            "isError": is_error,
        },
    }


def _open_http_connection(
    url: str,
    timeout_s: int,
    ssl_ctx: ssl.SSLContext | None,
) -> tuple[http.client.HTTPConnection, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname or "127.0.0.1",
            parsed.port or 443,
            timeout=timeout_s,
            context=ssl_ctx,
        )
    else:
        conn = http.client.HTTPConnection(
            parsed.hostname or "127.0.0.1",
            parsed.port or 80,
            timeout=timeout_s,
        )
    req_target = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
    return conn, req_target


_STRICT_LINUX_RO_CMDS: set[str] = {
    "ls", "ll", "pwd", "id", "whoami", "uname", "hostname", "uptime", "date",
    "df", "du", "free", "ps", "vmstat", "iostat", "ss", "netstat", "ifconfig",
    "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "rg", "stat", "file",
    "readlink", "realpath", "which", "whereis", "env", "printenv", "lsof",
    "dmesg", "journalctl", "sort", "uniq", "cut", "tr", "echo", "printf", "nl",
    "md5sum", "sha256sum", "lsblk", "lscpu", "nproc", "getent", "dig", "nslookup",
    "host", "ip", "ping", "traceroute", "tracepath", "arp", "route",
}
_STRICT_LINUX_RO_PIPE_FILTERS: set[str] = {
    "grep", "egrep", "fgrep", "rg", "head", "tail", "wc", "sort", "uniq",
    "cut", "tr", "nl", "cat",
}
_STRICT_WIN_RO_CMDS: set[str] = {
    "get-process", "get-service", "get-volume", "get-childitem", "get-content",
    "get-item", "get-date", "get-ciminstance", "get-netipaddress", "get-nettcpconnection",
    "hostname", "whoami", "ipconfig", "systeminfo", "netstat", "tasklist",
}
_STRICT_WIN_PIPE_FILTERS: set[str] = {
    "select-object", "where-object", "format-table", "format-list", "sort-object",
    "measure-object", "select-string", "findstr",
}
_FORBIDDEN_RO_SHELL_SUBSTRINGS = (
    "\n", "\r", ";", "&&", "||", ">", "<", "`", "$(", "${", "\x00",
)


def _is_lan_ipv4_addr(addr: ipaddress.IPv4Address, allow_loopback: bool = False) -> bool:
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_reserved:
        return False
    if addr.is_loopback:
        return allow_loopback
    if addr.is_private:
        return True
    return addr in ipaddress.IPv4Network("100.64.0.0/10")


def _is_loopback_host(host: str) -> bool:
    raw = (host or "").strip().lower()
    if raw in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def _detect_local_lan_ips(explicit_host: str = "", include_loopback: bool = False) -> list[str]:
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(ip_str: str) -> None:
        raw = (ip_str or "").strip()
        if not raw:
            return
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return
        if not isinstance(addr, ipaddress.IPv4Address):
            return
        if not _is_lan_ipv4_addr(addr, allow_loopback=include_loopback):
            return
        norm = str(addr)
        if norm not in seen:
            seen.add(norm)
            candidates.append(norm)

    if explicit_host:
        _add(explicit_host)

    # Probe primary outbound LAN interface via UDP route lookup (sends no packets)
    for target_ip, target_port in (("8.8.8.8", 80), ("1.1.1.1", 80), ("10.255.255.255", 1), ("192.168.0.1", 1)):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.2)
            sock.connect((target_ip, target_port))
            _add(sock.getsockname()[0])
        except OSError:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            sockaddr = info[4]
            if sockaddr:
                _add(str(sockaddr[0]))
    except OSError:
        pass

    if include_loopback:
        _add("127.0.0.1")

    return candidates[:8]


def _apply_exec_output_filters(text: str, grep_text: str = "", tail_lines: int | None = None) -> str:
    if not text:
        return text
    lines = text.splitlines(keepends=True)
    if grep_text:
        lines = [ln for ln in lines if grep_text in ln]
    if tail_lines is not None and tail_lines > 0 and len(lines) > tail_lines:
        lines = lines[-tail_lines:]
    return "".join(lines)


def _is_strictly_readonly_cmd(cmd: str, target_os: str = "") -> bool:
    """Conservative local readonly check. Uncertain or write commands return False and go through Hub authorization."""
    raw = (cmd or "").strip()
    if not raw or len(raw) > 2048:
        return False
    for bad in _FORBIDDEN_RO_SHELL_SUBSTRINGS:
        if bad in raw:
            return False

    is_win = "windows" in (target_os or "").lower()
    segments = [seg.strip() for seg in raw.split("|")]
    if not segments or any(not seg for seg in segments) or len(segments) > 4:
        return False

    if is_win:
        if "&" in raw:
            return False
        for idx, seg in enumerate(segments):
            try:
                tokens = shlex.split(seg, posix=False)
            except ValueError:
                return False
            if not tokens:
                return False
            head = tokens[0].strip("\"'").lower()
            if head.endswith(".exe"):
                head = head[:-4]
            if idx == 0:
                if head not in _STRICT_WIN_RO_CMDS:
                    return False
                if head == "ipconfig" and any(t.lower() in ("/release", "/renew", "/flushdns", "/registerdns") for t in tokens[1:]):
                    return False
            else:
                if head not in _STRICT_WIN_PIPE_FILTERS:
                    return False
        return True

    # Linux / POSIX conservative readonly check
    if "&" in raw:
        return False
    for idx, seg in enumerate(segments):
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            return False
        if not tokens:
            return False
        head = os.path.basename(tokens[0]).lower()
        rest = tokens[1:]
        if idx > 0:
            if head not in _STRICT_LINUX_RO_PIPE_FILTERS:
                return False
            continue
        if head in _STRICT_LINUX_RO_CMDS:
            if head == "ip":
                if not rest or rest[0].lower() not in ("a", "addr", "address", "r", "route", "l", "link", "n", "neigh"):
                    return False
                if any(t.lower() in ("add", "del", "delete", "change", "replace", "set", "flush") for t in rest):
                    return False
            elif head == "ifconfig" and len(rest) > 1:
                return False
            continue
        if head == "find":
            lower_rest = {t.lower() for t in rest}
            if lower_rest & {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprint0", "-fprintf"}:
                return False
            continue
        if head == "systemctl":
            if rest and rest[0].lower() in ("status", "is-active", "is-enabled", "list-units", "list-unit-files", "show", "cat"):
                continue
            return False
        if head == "docker":
            if rest and rest[0].lower() in ("ps", "logs", "inspect", "images", "stats", "version", "info", "top", "port"):
                continue
            return False
        if head == "kubectl":
            if rest and rest[0].lower() in ("get", "describe", "logs", "top", "version", "cluster-info"):
                continue
            return False
        if head == "nginx":
            if rest and all(t in ("-t", "-T", "-v", "-V") for t in rest):
                continue
            return False
        if head == "crontab":
            if rest == ["-l"]:
                continue
            return False
        if head == "git":
            if rest and rest[0].lower() in ("status", "log", "diff", "branch", "show", "rev-parse", "remote"):
                if rest[0].lower() == "branch" and any(t in ("-d", "-D", "-m", "-M", "-c", "-C") for t in rest[1:]):
                    return False
                if rest[0].lower() == "remote" and any(t in ("add", "remove", "rm", "rename", "set-url") for t in rest[1:]):
                    return False
                continue
            return False
        return False
    return True


def _hub_admin_json(
    hub_base: str,
    path: str,
    token: str,
    payload: dict,
    timeout_s: float,
    ssl_ctx: ssl.SSLContext | None,
    session_id: str = "",
) -> tuple[int, dict | None]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "User-Agent": USER_AGENT,
        "X-Ops-Source": "mcp",
    }
    if len(body) >= 2048:
        compressed = gzip.compress(body, compresslevel=5)
        if len(compressed) < len(body):
            body = compressed
            headers["Content-Encoding"] = "gzip"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if session_id:
        headers["Mcp-Session-Id"] = session_id

    req = urllib.request.Request(f"{hub_base}{path}", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s, context=ssl_ctx) as resp:
            raw_bytes = resp.read()
            if (resp.headers.get("Content-Encoding") or "").strip().lower() == "gzip" and raw_bytes:
                raw_bytes = gzip.decompress(raw_bytes)
            raw = raw_bytes.decode("utf-8", errors="replace").strip()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw_bytes = exc.read()
        if (exc.headers.get("Content-Encoding") or "").strip().lower() == "gzip" and raw_bytes:
            try:
                raw_bytes = gzip.decompress(raw_bytes)
            except Exception:
                pass
        raw = raw_bytes.decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = None
        return exc.code, parsed
    except Exception:
        return 0, None


class DirectPeer:
    """In-memory state for a LAN-direct connected remote agent."""

    def __init__(
        self,
        agent_id: str,
        target_name: str,
        direct_token: str,
        hostname: str = "",
        os_info: str = "",
        runtime: str = "",
        direct_url: str = "",
        lease_seconds: int = 300,
    ) -> None:
        self.agent_id = agent_id
        self.target_name = target_name
        self.direct_token = direct_token
        self.hostname = hostname
        self.os_info = os_info
        self.runtime = runtime
        self.direct_url = direct_url
        self.lease_seconds = lease_seconds
        now = time.time()
        self.created_at = now
        self.last_poll_at = now
        self.connected = False
        self.disconnected = False
        self.task_queue: queue.Queue[dict] = queue.Queue()
        self.pending_tasks: dict[str, dict] = {}

    def is_online(self) -> bool:
        if self.disconnected or not self.connected:
            return False
        return (time.time() - self.last_poll_at) <= 45.0


class _DirectHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], manager: "LanDirectManager") -> None:
        self.manager = manager
        super().__init__(server_address, _DirectRequestHandler)


class _DirectRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _bearer_token(self) -> str:
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _read_body(self, max_bytes: int = 16 * 1024 * 1024) -> bytes:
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
            raw = gzip.decompress(raw)
            if len(raw) > max_bytes:
                raise ValueError("decompressed body too large")
        return raw

    def _send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        mgr: LanDirectManager = self.server.manager  # type: ignore[attr-defined]

        if parsed.path == "/api/direct/poll":
            agent_id = (qs.get("id") or [""])[0].strip()
            try:
                wait_s = max(0, min(30, int((qs.get("wait") or ["25"])[0])))
            except ValueError:
                wait_s = 25
            peer = mgr.authenticate_peer(agent_id, self._bearer_token())
            if peer is None:
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return
            peer.last_poll_at = time.time()
            peer.connected = True
            if mgr.is_closing() or peer.disconnected:
                self._send_json(410, {"ok": False, "error": "disconnected"})
                return
            try:
                task = peer.task_queue.get(timeout=wait_s)
            except queue.Empty:
                task = None
            peer.last_poll_at = time.time()
            if mgr.is_closing() or peer.disconnected:
                self._send_json(410, {"ok": False, "error": "disconnected"})
                return
            if task is None:
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            tid = str(task.get("task_id") or "")
            with mgr.lock:
                entry = peer.pending_tasks.get(tid)
                if entry is not None:
                    entry["dispatched"] = True
            self._send_json(200, {"ok": True, "task": task})
            return

        if parsed.path == "/api/direct/file":
            agent_id = (qs.get("id") or [""])[0].strip()
            file_id = (qs.get("file_id") or [""])[0].strip()
            dl_token = (qs.get("token") or [""])[0].strip()
            peer = mgr.authenticate_peer(agent_id, self._bearer_token())
            if peer is None:
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return
            peer.last_poll_at = time.time()
            grant = mgr.verify_file_grant(file_id, agent_id, dl_token)
            if grant is None:
                self._send_json(404, {"ok": False, "error": "file grant not found or expired"})
                return
            local_path = grant["local_path"]
            try:
                file_size = os.path.getsize(local_path)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(file_size))
                self.send_header("X-File-SHA256", grant["sha256"])
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                with open(local_path, "rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return

        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        mgr: LanDirectManager = self.server.manager  # type: ignore[attr-defined]

        if parsed.path == "/api/direct/hello":
            try:
                raw = self._read_body(max_bytes=64 * 1024)
                data = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
                return
            agent_id = str(data.get("agent_id") or "").strip()
            token = self._bearer_token()
            ok = mgr.handle_hello(agent_id=agent_id, token=token)
            if not ok:
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return
            self._send_json(200, {"ok": True, "bridge_id": mgr.bridge_id})
            return

        if parsed.path == "/api/direct/result":
            try:
                raw = self._read_body(max_bytes=16 * 1024 * 1024)
                data = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
                return
            agent_id = str(data.get("agent_id") or "").strip()
            task_id = str(data.get("task_id") or "").strip()
            result = data.get("result")
            peer = mgr.authenticate_peer(agent_id, self._bearer_token())
            if peer is None:
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return
            peer.last_poll_at = time.time()
            if not isinstance(result, dict):
                result = {"ok": False, "error": "invalid result"}
            mgr.submit_result(peer, task_id, result)
            self._send_json(200, {"ok": True})
            return

        if parsed.path == "/api/direct/upload_file":
            agent_id = (qs.get("id") or [""])[0].strip()
            grant_id = (qs.get("grant_id") or [""])[0].strip()
            up_token = (qs.get("token") or [""])[0].strip()
            peer = mgr.authenticate_peer(agent_id, self._bearer_token())
            if peer is None:
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return
            peer.last_poll_at = time.time()
            grant = mgr.consume_upload_grant(grant_id, agent_id, up_token)
            if grant is None:
                self._send_json(404, {"ok": False, "error": "upload grant not found, expired, or invalid"})
                return
            try:
                length_hdr = self.headers.get("Content-Length")
                remaining = int(length_hdr) if length_hdr else None
            except ValueError:
                remaining = None
            max_bytes = int(grant.get("max_bytes") or 512 * 1024 * 1024)
            tmp_path = grant["tmp_path"]
            hasher = hashlib.sha256()
            total_bytes = 0
            try:
                with open(tmp_path, "wb") as fh:
                    if remaining is not None:
                        if remaining > max_bytes:
                            raise ValueError(f"file too large ({remaining} bytes, limit {max_bytes})")
                        left = remaining
                        while left > 0:
                            chunk = self.rfile.read(min(65536, left))
                            if not chunk:
                                raise ValueError("unexpected EOF during upload")
                            hasher.update(chunk)
                            fh.write(chunk)
                            total_bytes += len(chunk)
                            left -= len(chunk)
                    else:
                        while True:
                            chunk = self.rfile.read(65536)
                            if not chunk:
                                break
                            total_bytes += len(chunk)
                            if total_bytes > max_bytes:
                                raise ValueError(f"file too large (limit {max_bytes})")
                            hasher.update(chunk)
                            fh.write(chunk)
                sha256_hex = hasher.hexdigest()
                mgr.complete_upload_grant(grant_id, size_bytes=total_bytes, sha256=sha256_hex)
                self._send_json(200, {"ok": True, "size_bytes": total_bytes, "sha256": sha256_hex})
            except Exception as exc:
                mgr.complete_upload_grant(grant_id, error=str(exc))
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        self._send_json(404, {"ok": False, "error": "not found"})


class LanDirectManager:
    """Manages local LAN-direct listener, Hub negotiation/authorization, and automatic fallback."""

    def __init__(
        self,
        hub_base: str,
        hub_token: str,
        ssl_ctx: ssl.SSLContext | None,
        cfg: BridgeConfig,
    ) -> None:
        self.hub_base = hub_base.rstrip("/")
        self.hub_token = hub_token
        self.ssl_ctx = ssl_ctx
        self.cfg = cfg
        self.bridge_id = f"brg_{secrets.token_hex(6)}"
        self.lock = threading.RLock()
        self._closing = False
        self._hub_unsupported = False
        self._server: _DirectHTTPServer | None = None
        self._server_thread: threading.Thread | None = None
        self.listen_port: int = 0
        self.lan_ips: list[str] = []
        self.direct_urls: list[str] = []
        self._peers: dict[str, DirectPeer] = {}
        self._target_to_agent: dict[str, str] = {}
        self._pending_tokens: dict[str, dict] = {}
        self._cooldowns: dict[str, float] = {}
        self._file_grants: dict[str, dict] = {}
        self._upload_grants: dict[str, dict] = {}

        if cfg.lan_direct:
            self._start_listener()

    def _start_listener(self) -> None:
        hub_host = urllib.parse.urlparse(self.hub_base).hostname or ""
        include_loopback = _is_loopback_host(hub_host)
        self.lan_ips = _detect_local_lan_ips(
            explicit_host=self.cfg.lan_direct_host,
            include_loopback=include_loopback,
        )
        if not self.lan_ips:
            return
        bind_port = max(0, min(65535, int(self.cfg.lan_direct_port or 0)))
        srv: _DirectHTTPServer | None = None
        try:
            srv = _DirectHTTPServer(("0.0.0.0", bind_port), self)
        except OSError:
            if bind_port != 0:
                try:
                    srv = _DirectHTTPServer(("0.0.0.0", 0), self)
                    sys.stderr.write(
                        f"[ops-mcp-bridge] Warning: LAN direct port {bind_port} is busy, fell back to {srv.server_address[1]}\n"
                    )
                except OSError:
                    srv = None
        if srv is None:
            return
        self._server = srv
        self.listen_port = int(srv.server_address[1])
        self.direct_urls = [f"http://{ip}:{self.listen_port}" for ip in self.lan_ips]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True)
        t.start()
        self._server_thread = t

    @property
    def active(self) -> bool:
        return bool(self._server is not None and self.direct_urls and not self._closing and not self._hub_unsupported)

    def is_closing(self) -> bool:
        return self._closing

    def close(self) -> None:
        self._closing = True
        with self.lock:
            for peer in self._peers.values():
                peer.disconnected = True
                for entry in peer.pending_tasks.values():
                    entry["holder"].update({"ok": False, "error": "bridge closing"})
                    entry["event"].set()
                peer.pending_tasks.clear()
                try:
                    peer.task_queue.put_nowait({"task_id": "close", "action": "direct_close"})
                except Exception:
                    pass
            self._peers.clear()
        srv = self._server
        self._server = None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass

    def invalidate_target(self, target: str) -> None:
        key = (target or "").strip()
        if not key:
            return
        with self.lock:
            aid = self._target_to_agent.pop(key, "")
            self._cooldowns.pop(key, None)
            if aid:
                peer = self._peers.pop(aid, None)
                if peer is not None:
                    peer.disconnected = True
                    try:
                        peer.task_queue.put_nowait({"task_id": "close", "action": "direct_close"})
                    except Exception:
                        pass
                self._cooldowns.pop(aid, None)
                for k in [k for k, v in self._target_to_agent.items() if v == aid]:
                    self._target_to_agent.pop(k, None)

    def _drop_peer(self, peer: DirectPeer) -> None:
        with self.lock:
            peer.disconnected = True
            cur = self._peers.get(peer.agent_id)
            if cur is peer:
                self._peers.pop(peer.agent_id, None)
            for k in [k for k, v in self._target_to_agent.items() if v == peer.agent_id]:
                self._target_to_agent.pop(k, None)

    def authenticate_peer(self, agent_id: str, token: str) -> DirectPeer | None:
        if not agent_id or not token:
            return None
        with self.lock:
            peer = self._peers.get(agent_id)
            if peer is None or peer.disconnected:
                return None
            if not hmac.compare_digest(peer.direct_token, token):
                return None
            return peer

    def handle_hello(self, agent_id: str, token: str) -> bool:
        if not agent_id or not token:
            return False
        now = time.time()
        with self.lock:
            # Prune expired pending tokens
            for tok in [t for t, m in self._pending_tokens.items() if now - m["created_at"] > 30.0]:
                self._pending_tokens.pop(tok, None)

            pending = self._pending_tokens.get(token)
            if pending is not None:
                old = self._peers.get(agent_id)
                if old is not None and old is not pending.get("peer"):
                    old.disconnected = True
                peer = DirectPeer(
                    agent_id=agent_id,
                    target_name=pending.get("target_hint") or agent_id,
                    direct_token=token,
                    lease_seconds=self.cfg.lan_direct_lease_seconds,
                )
                peer.connected = True
                peer.last_poll_at = now
                self._peers[agent_id] = peer
                pending["agent_id"] = agent_id
                pending["peer"] = peer
                pending["ready_event"].set()
                return True

            existing = self._peers.get(agent_id)
            if existing is not None and not existing.disconnected and hmac.compare_digest(existing.direct_token, token):
                existing.connected = True
                existing.last_poll_at = now
                return True
            return False

    def submit_result(self, peer: DirectPeer, task_id: str, result: dict) -> None:
        with self.lock:
            entry = peer.pending_tasks.get(task_id)
            if entry is None:
                return
            entry["holder"].update(result)
            entry["event"].set()

    def verify_file_grant(self, file_id: str, agent_id: str, dl_token: str) -> dict | None:
        now = time.time()
        with self.lock:
            for fid in [k for k, v in self._file_grants.items() if v["expires_at"] <= now]:
                self._file_grants.pop(fid, None)
            grant = self._file_grants.get(file_id)
            if grant is None:
                return None
            if grant["agent_id"] != agent_id or not hmac.compare_digest(grant["token"], dl_token):
                return None
            return dict(grant)

    def consume_upload_grant(self, grant_id: str, agent_id: str, up_token: str) -> dict | None:
        now = time.time()
        with self.lock:
            for gid in [k for k, v in self._upload_grants.items() if v["expires_at"] <= now]:
                self._upload_grants.pop(gid, None)
            grant = self._upload_grants.get(grant_id)
            if grant is None or grant.get("used"):
                return None
            if grant["agent_id"] != agent_id or not hmac.compare_digest(grant["token"], up_token):
                return None
            grant["used"] = True
            return dict(grant)

    def complete_upload_grant(self, grant_id: str, size_bytes: int = 0, sha256: str = "", error: str = "") -> None:
        with self.lock:
            grant = self._upload_grants.get(grant_id)
            if grant is None:
                return
            grant["size_bytes"] = size_bytes
            grant["sha256"] = sha256
            grant["error"] = error
            grant["completed"] = True

    def ensure_peer(self, target: str) -> DirectPeer | None:
        if not self.active:
            return None
        key = (target or "").strip()
        if not key:
            return None

        now = time.time()
        with self.lock:
            aid = self._target_to_agent.get(key)
            if aid:
                peer = self._peers.get(aid)
                if peer is not None and peer.is_online():
                    return peer
                if peer is not None:
                    self._drop_peer(peer)
            # Also allow direct lookup if caller passed agent_id
            peer_direct = self._peers.get(key)
            if peer_direct is not None and peer_direct.is_online():
                return peer_direct
            cd_until = self._cooldowns.get(key, 0.0)
            if cd_until > now:
                return None

        direct_token = secrets.token_hex(24)
        ready_event = threading.Event()
        with self.lock:
            self._pending_tokens[direct_token] = {
                "created_at": time.time(),
                "target_hint": key,
                "ready_event": ready_event,
                "agent_id": "",
                "peer": None,
            }

        try:
            status, resp = _hub_admin_json(
                self.hub_base,
                "/api/admin/direct/negotiate",
                self.hub_token,
                {
                    "target": key,
                    "bridge_id": self.bridge_id,
                    "direct_urls": self.direct_urls,
                    "bridge_lan_ips": self.lan_ips,
                    "direct_token": direct_token,
                    "lease_seconds": self.cfg.lan_direct_lease_seconds,
                    "probe_timeout_ms": self.cfg.lan_direct_probe_timeout_ms,
                    "extra_subnets": list(self.cfg.lan_direct_subnets),
                },
                timeout_s=18.0,
                ssl_ctx=self.ssl_ctx,
            )
            if status == 404:
                self._hub_unsupported = True
                return None
            if status != 200 or not isinstance(resp, dict) or not resp.get("connected"):
                cd = max(10, int(self.cfg.lan_direct_cooldown_seconds))
                with self.lock:
                    self._cooldowns[key] = time.time() + cd
                    if isinstance(resp, dict) and resp.get("agent_id"):
                        self._cooldowns[str(resp["agent_id"])] = time.time() + cd
                return None

            agent_id = str(resp.get("agent_id") or "").strip()
            target_name = str(resp.get("target") or key).strip()
            ready_event.wait(timeout=1.5)
            with self.lock:
                peer = self._peers.get(agent_id)
                if peer is None:
                    return None
                peer.target_name = target_name
                peer.hostname = str(resp.get("hostname") or "")
                peer.os_info = str(resp.get("os") or "")
                peer.runtime = str(resp.get("runtime") or "")
                peer.direct_url = str(resp.get("direct_url") or "")
                self._target_to_agent[key] = agent_id
                self._target_to_agent[target_name] = agent_id
                self._target_to_agent[agent_id] = agent_id
                self._cooldowns.pop(key, None)
                self._cooldowns.pop(target_name, None)
                self._cooldowns.pop(agent_id, None)
                sys.stderr.write(
                    f"[ops-mcp-bridge] LAN direct connected: target={target_name} url={peer.direct_url} ({resp.get('match_reason') or 'lan'})\n"
                )
                return peer
        finally:
            with self.lock:
                self._pending_tokens.pop(direct_token, None)

    def authorize_action(
        self,
        peer: DirectPeer,
        action: str,
        payload: dict,
        session_id: str = "",
    ) -> tuple[bool, dict | None]:
        req_body = {
            "target": peer.target_name,
            "agent_id": peer.agent_id,
            "action": action,
            "session_id": session_id,
            **payload,
        }
        status, resp = _hub_admin_json(
            self.hub_base,
            "/api/admin/direct/authorize",
            self.hub_token,
            req_body,
            timeout_s=15.0,
            ssl_ctx=self.ssl_ctx,
            session_id=session_id,
        )
        if status == 404:
            self._hub_unsupported = True
            return False, None
        if status != 200 or not isinstance(resp, dict):
            return False, None
        if resp.get("allowed"):
            if resp.get("target"):
                peer.target_name = str(resp["target"])
            if resp.get("os"):
                peer.os_info = str(resp["os"])
            return True, None
        err_payload = resp.get("error_payload")
        if isinstance(err_payload, dict):
            return False, err_payload
        return False, {"ok": False, "error": str(resp.get("error") or "action not authorized")}

    def audit_async(
        self,
        peer: DirectPeer,
        action: str,
        ok: bool,
        status: str,
        duration_ms: int,
        request_meta: dict,
        response_meta: dict,
        session_id: str = "",
    ) -> None:
        body = {
            "agent_id": peer.agent_id,
            "target": peer.target_name,
            "action": action,
            "ok": ok,
            "status": status,
            "duration_ms": duration_ms,
            "request": request_meta,
            "response": response_meta,
            "session_id": session_id,
        }

        def _send() -> None:
            try:
                _hub_admin_json(
                    self.hub_base,
                    "/api/admin/direct/audit",
                    self.hub_token,
                    body,
                    timeout_s=5.0,
                    ssl_ctx=self.ssl_ctx,
                    session_id=session_id,
                )
            except Exception:
                pass

        threading.Thread(target=_send, daemon=True).start()

    def dispatch_task(
        self,
        peer: DirectPeer,
        action: str,
        payload: dict,
        wait_timeout: float = 35.0,
    ) -> tuple[dict, bool]:
        task_id = f"dtsk_{secrets.token_hex(6)}"
        done_event = threading.Event()
        holder: dict = {}
        entry = {"event": done_event, "holder": holder, "dispatched": False}
        task = {"task_id": task_id, "action": action, **payload}

        with self.lock:
            if not peer.is_online():
                return {"ok": False, "error": "lan direct peer offline"}, False
            peer.pending_tasks[task_id] = entry
            peer.task_queue.put(task)

        finished = done_event.wait(timeout=wait_timeout)
        with self.lock:
            peer.pending_tasks.pop(task_id, None)
            dispatched = bool(entry.get("dispatched", False))

        if not finished:
            if not dispatched:
                self._drop_peer(peer)
            return {"ok": False, "error": f"lan direct timed out after {wait_timeout:.1f}s"}, dispatched
        return holder, dispatched

    def handle_tool_call(
        self,
        tool_name: str,
        req_id: object,
        arguments: dict,
        session_id: str,
        cfg: BridgeConfig,
    ) -> dict | None:
        if tool_name not in ("exec_cmd", "read_file", "patch_file", "upload_file"):
            return None
        target = str(arguments.get("target") or "").strip()
        if not target:
            return None
        peer = self.ensure_peer(target)
        if peer is None:
            return None

        t0 = time.time()

        if tool_name == "exec_cmd":
            cmd = str(arguments.get("cmd") or "")
            cwd = str(arguments.get("cwd") or "")
            if not _is_strictly_readonly_cmd(cmd, target_os=peer.os_info):
                allowed, err_payload = self.authorize_action(
                    peer, "exec_cmd", {"cmd": cmd, "cwd": cwd}, session_id=session_id
                )
                if not allowed:
                    if err_payload is not None:
                        return _transform_tool_call_response(
                            tool_name, _mcp_tool_response(req_id, err_payload, is_error=True, raw=True), cfg
                        )
                    return None
                is_write_op = True
            else:
                is_write_op = False

            try:
                timeout_s = max(1, min(120, int(arguments.get("timeout_seconds", 30))))
            except (TypeError, ValueError):
                timeout_s = 30
            try:
                max_bytes = max(512, min(262144, int(arguments.get("max_bytes", 32768))))
            except (TypeError, ValueError):
                max_bytes = 32768
            grep_text = str(arguments.get("grep") or "")
            tail_lines_val: int | None = None
            if arguments.get("tail_lines") is not None:
                try:
                    tail_lines_val = max(1, min(5000, int(arguments["tail_lines"])))
                except (TypeError, ValueError):
                    return _mcp_tool_response(req_id, {"ok": False, "error": "tail_lines must be an integer"}, is_error=True, raw=cfg.raw)

            task_payload: dict = {
                "cmd": cmd,
                "timeout_seconds": timeout_s,
                "cwd": cwd,
                "max_bytes": max_bytes,
            }
            req_meta: dict = {"cmd": cmd, "cwd": cwd}
            if grep_text:
                task_payload["grep"] = grep_text
                req_meta["grep"] = grep_text
            if tail_lines_val is not None:
                task_payload["tail_lines"] = tail_lines_val
                req_meta["tail_lines"] = tail_lines_val

            res, dispatched = self.dispatch_task(peer, "exec_cmd", task_payload, wait_timeout=timeout_s + 10.0)
            if not res.get("ok") and not dispatched:
                return None  # Safe fallback to cloud Hub
            if not res.get("ok") and not is_write_op and "lan direct" in str(res.get("error") or "").lower():
                self._drop_peer(peer)
                return None

            if (grep_text or tail_lines_val is not None) and not res.get("filtered"):
                if isinstance(res.get("stdout"), str) and res["stdout"]:
                    res["stdout"] = _apply_exec_output_filters(res["stdout"], grep_text, tail_lines_val)
                if isinstance(res.get("stderr"), str) and res["stderr"]:
                    res["stderr"] = _apply_exec_output_filters(res["stderr"], grep_text, tail_lines_val)
                res["filtered"] = True

            is_err = not bool(res.get("ok", False))
            self.audit_async(
                peer=peer,
                action="exec_cmd",
                ok=not is_err,
                status="ok" if not is_err else "error",
                duration_ms=int((time.time() - t0) * 1000),
                request_meta=req_meta,
                response_meta={
                    "exit_code": res.get("exit_code"),
                    "stdout": str(res.get("stdout") or "")[:16384],
                    "stderr": str(res.get("stderr") or "")[:16384],
                    "error": str(res.get("error") or "")[:4096],
                    "truncated": bool(res.get("truncated", False)),
                },
                session_id=session_id,
            )
            out_payload = {"target": peer.target_name, "agent_id": peer.agent_id, "transport": "lan_direct", **res}
            return _transform_tool_call_response(
                tool_name, _mcp_tool_response(req_id, out_payload, is_error=is_err, raw=True), cfg
            )

        if tool_name == "read_file":
            path = str(arguments.get("path") or "").strip()
            if not path:
                return _mcp_tool_response(req_id, {"ok": False, "error": "path is required"}, is_error=True, raw=cfg.raw)
            try:
                tail_lines = max(1, min(5000, int(arguments.get("tail_lines", 200))))
                max_bytes = max(512, min(262144, int(arguments.get("max_bytes", 65536))))
            except (TypeError, ValueError):
                tail_lines, max_bytes = 200, 65536
            payload: dict = {"path": path, "tail_lines": tail_lines, "max_bytes": max_bytes}
            if arguments.get("start_line") is not None:
                payload["start_line"] = int(arguments["start_line"])
            if arguments.get("end_line") is not None:
                payload["end_line"] = int(arguments["end_line"])
            if arguments.get("grep"):
                payload["grep"] = str(arguments["grep"])

            res, dispatched = self.dispatch_task(peer, "read_file", payload, wait_timeout=25.0)
            if not res.get("ok") and (not dispatched or "lan direct" in str(res.get("error") or "").lower()):
                self._drop_peer(peer)
                return None
            if "content" not in res and isinstance(res.get("stdout"), str):
                res["content"] = res["stdout"]
            if "path" not in res:
                res["path"] = path
            is_err = not bool(res.get("ok", False))
            self.audit_async(
                peer=peer,
                action="read_file",
                ok=not is_err,
                status="ok" if not is_err else "error",
                duration_ms=int((time.time() - t0) * 1000),
                request_meta={
                    "path": path,
                    "tail_lines": payload.get("tail_lines"),
                    "start_line": payload.get("start_line"),
                    "end_line": payload.get("end_line"),
                    "grep": payload.get("grep", ""),
                },
                response_meta={
                    "total_lines": res.get("total_lines"),
                    "returned_lines": res.get("returned_lines"),
                    "content": str(res.get("content") or "")[:16384],
                    "error": str(res.get("error") or "")[:4096],
                    "truncated": bool(res.get("truncated", False)),
                },
                session_id=session_id,
            )
            out_payload = {"target": peer.target_name, "agent_id": peer.agent_id, "transport": "lan_direct", **res}
            return _transform_tool_call_response(
                tool_name, _mcp_tool_response(req_id, out_payload, is_error=is_err, raw=True), cfg
            )

        if tool_name == "patch_file":
            remote_path = str(arguments.get("remote_path") or "").strip()
            old_text = arguments.get("old_text")
            new_text = arguments.get("new_text")
            old_str = str(old_text) if old_text is not None else ""
            new_str = str(new_text) if new_text is not None else ""
            replace_all = bool(arguments.get("replace_all", False))
            create_backup = bool(arguments.get("create_backup", False))
            allowed, err_payload = self.authorize_action(
                peer, "patch_file", {"remote_path": remote_path}, session_id=session_id
            )
            if not allowed:
                if err_payload is not None:
                    return _mcp_tool_response(req_id, err_payload, is_error=True, raw=cfg.raw)
                return None
            if not remote_path:
                return _mcp_tool_response(req_id, {"ok": False, "error": "remote_path is required"}, is_error=True, raw=cfg.raw)
            if not old_str:
                return _mcp_tool_response(req_id, {"ok": False, "error": "old_text must be non-empty"}, is_error=True, raw=cfg.raw)

            res, dispatched = self.dispatch_task(
                peer,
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
            if not res.get("ok") and not dispatched:
                return None
            is_err = not bool(res.get("ok", False))
            self.audit_async(
                peer=peer,
                action="patch_file",
                ok=not is_err,
                status="ok" if not is_err else "error",
                duration_ms=int((time.time() - t0) * 1000),
                request_meta={
                    "remote_path": remote_path,
                    "old_bytes": len(old_str.encode("utf-8", errors="replace")),
                    "new_bytes": len(new_str.encode("utf-8", errors="replace")),
                    "replace_all": replace_all,
                    "create_backup": create_backup,
                },
                response_meta={
                    "remote_path": res.get("remote_path", remote_path),
                    "replacements": res.get("replacements"),
                    "bytes_written": res.get("bytes_written"),
                    "backup_path": res.get("backup_path", ""),
                    "error": str(res.get("error") or "")[:4096],
                },
                session_id=session_id,
            )
            out_payload = {"target": peer.target_name, "agent_id": peer.agent_id, "transport": "lan_direct", **res}
            return _mcp_tool_response(req_id, out_payload, is_error=is_err, raw=cfg.raw)

        if tool_name == "upload_file":
            remote_path = str(arguments.get("remote_path") or "").strip()
            content_str = str(arguments.get("content") or "")
            is_b64 = bool(arguments.get("is_base64", False))
            chmod_str = str(arguments.get("chmod") or "")
            allowed, err_payload = self.authorize_action(
                peer, "upload_file", {"remote_path": remote_path}, session_id=session_id
            )
            if not allowed:
                if err_payload is not None:
                    return _mcp_tool_response(req_id, err_payload, is_error=True, raw=cfg.raw)
                return None
            if not remote_path:
                return _mcp_tool_response(req_id, {"ok": False, "error": "remote_path is required"}, is_error=True, raw=cfg.raw)

            res, dispatched = self.dispatch_task(
                peer,
                "upload_file",
                {"remote_path": remote_path, "content": content_str, "is_base64": is_b64, "chmod": chmod_str},
                wait_timeout=25.0,
            )
            if not res.get("ok") and not dispatched:
                return None
            is_err = not bool(res.get("ok", False))
            self.audit_async(
                peer=peer,
                action="upload_file",
                ok=not is_err,
                status="ok" if not is_err else "error",
                duration_ms=int((time.time() - t0) * 1000),
                request_meta={
                    "remote_path": remote_path,
                    "bytes": len(content_str.encode("utf-8", errors="replace")),
                    "is_base64": is_b64,
                    "chmod": chmod_str,
                },
                response_meta={
                    "remote_path": res.get("remote_path", remote_path),
                    "bytes_written": res.get("bytes_written"),
                    "error": str(res.get("error") or "")[:4096],
                },
                session_id=session_id,
            )
            out_payload = {"target": peer.target_name, "agent_id": peer.agent_id, "transport": "lan_direct", **res}
            return _mcp_tool_response(req_id, out_payload, is_error=is_err, raw=cfg.raw)

        return None

    def handle_upload_local_file(
        self,
        req_id: object,
        arguments: dict,
        session_id: str,
        cfg: BridgeConfig,
    ) -> dict | None:
        target = str(arguments.get("target") or "").strip()
        local_path = str(arguments.get("local_path") or "").strip()
        remote_path = str(arguments.get("remote_path") or "").strip()
        chmod_str = str(arguments.get("chmod") or "").strip()
        if not target or not local_path or not remote_path:
            return None
        expanded = os.path.expanduser(local_path)
        if not os.path.isfile(expanded):
            return None

        peer = self.ensure_peer(target)
        if peer is None:
            return None

        t0 = time.time()
        allowed, err_payload = self.authorize_action(
            peer, "upload_local_file", {"remote_path": remote_path}, session_id=session_id
        )
        if not allowed:
            if err_payload is not None:
                return _mcp_tool_response(req_id, err_payload, is_error=True, raw=cfg.raw)
            return None

        try:
            timeout_s = max(10, min(600, int(arguments.get("timeout_seconds", 120))))
        except (TypeError, ValueError):
            timeout_s = 120

        hasher = hashlib.sha256()
        file_size = 0
        try:
            with open(expanded, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    file_size += len(chunk)
        except OSError as exc:
            return _mcp_tool_response(req_id, {"ok": False, "error": f"cannot read local file: {exc}"}, is_error=True, raw=cfg.raw)
        sha256_hex = hasher.hexdigest()

        file_id = f"dfl_{secrets.token_hex(6)}"
        dl_token = secrets.token_hex(16)
        with self.lock:
            self._file_grants[file_id] = {
                "agent_id": peer.agent_id,
                "token": dl_token,
                "local_path": expanded,
                "sha256": sha256_hex,
                "size_bytes": file_size,
                "expires_at": time.time() + timeout_s + 30,
            }

        try:
            res, dispatched = self.dispatch_task(
                peer,
                "fetch_file",
                {
                    "file_id": file_id,
                    "download_token": dl_token,
                    "remote_path": remote_path,
                    "sha256": sha256_hex,
                    "chmod": chmod_str,
                    "timeout_seconds": timeout_s,
                },
                wait_timeout=timeout_s + 20.0,
            )
            if not res.get("ok") and not dispatched:
                return None
            ok_flag = bool(res.get("ok", False))
            self.audit_async(
                peer=peer,
                action="upload_local_file",
                ok=ok_flag,
                status="ok" if ok_flag else "error",
                duration_ms=int((time.time() - t0) * 1000),
                request_meta={
                    "remote_path": remote_path,
                    "filename": os.path.basename(expanded),
                    "chmod": chmod_str,
                    "bytes": file_size,
                },
                response_meta={
                    "remote_path": res.get("remote_path", remote_path),
                    "bytes_written": res.get("bytes_written"),
                    "sha256": res.get("sha256", ""),
                    "error": str(res.get("error") or "")[:4096],
                },
                session_id=session_id,
            )
            out_data = {"target": peer.target_name, "agent_id": peer.agent_id, "transport": "lan_direct", **res}
            return _mcp_tool_response(req_id, out_data, is_error=not ok_flag, raw=cfg.raw)
        finally:
            with self.lock:
                self._file_grants.pop(file_id, None)

    def handle_download_remote_file(
        self,
        req_id: object,
        arguments: dict,
        session_id: str,
        cfg: BridgeConfig,
    ) -> dict | None:
        target = str(arguments.get("target") or "").strip()
        remote_path = str(arguments.get("remote_path") or "").strip()
        local_path = str(arguments.get("local_path") or "").strip()
        overwrite = bool(arguments.get("overwrite", False))
        if not target or not remote_path:
            return None

        peer = self.ensure_peer(target)
        if peer is None:
            return None

        try:
            timeout_s = max(10, min(600, int(arguments.get("timeout_seconds", 120))))
        except (TypeError, ValueError):
            timeout_s = 120

        remote_base = os.path.basename(remote_path.replace("\\", "/").rstrip("/")) or "download.bin"
        safe_base = _sanitize_name(remote_base, fallback="download.bin", max_len=80)
        if local_path:
            expanded = os.path.expanduser(local_path)
            if os.path.isdir(expanded):
                dest_path = os.path.abspath(os.path.join(expanded, safe_base))
            else:
                dest_path = os.path.abspath(expanded)
            if os.path.exists(dest_path) and not overwrite:
                return _mcp_tool_response(
                    req_id,
                    {"ok": False, "error": f"local file already exists (set overwrite=true to replace): {dest_path}"},
                    is_error=True,
                    raw=cfg.raw,
                )
        else:
            dl_dir = cfg.download_dir or _default_download_dir()
            _ensure_private_dir(dl_dir)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_target = _sanitize_name(peer.target_name, fallback="target", max_len=36)
            dest_path = os.path.abspath(os.path.join(dl_dir, f"{ts}_{safe_target}_{safe_base}"))

        parent = os.path.dirname(dest_path)
        if parent:
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError as exc:
                return _mcp_tool_response(req_id, {"ok": False, "error": f"cannot create local directory: {exc}"}, is_error=True, raw=cfg.raw)

        tmp_name = f".{os.path.basename(dest_path)}.ops-dl-tmp.{os.getpid()}.{secrets.token_hex(4)}"
        tmp_path = os.path.join(parent, tmp_name) if parent else tmp_name
        grant_id = f"dug_{secrets.token_hex(6)}"
        up_token = secrets.token_hex(16)
        max_bytes = max(1, int(os.environ.get("OPS_HUB_MAX_UPLOAD_MB", "512") or "512")) * 1024 * 1024

        with self.lock:
            self._upload_grants[grant_id] = {
                "agent_id": peer.agent_id,
                "token": up_token,
                "tmp_path": tmp_path,
                "max_bytes": max_bytes,
                "expires_at": time.time() + timeout_s + 30,
                "used": False,
                "completed": False,
                "size_bytes": 0,
                "sha256": "",
                "error": "",
            }

        t0 = time.time()
        try:
            res, dispatched = self.dispatch_task(
                peer,
                "push_file",
                {
                    "grant_id": grant_id,
                    "upload_token": up_token,
                    "remote_path": remote_path,
                    "timeout_seconds": timeout_s,
                    "max_bytes": max_bytes,
                },
                wait_timeout=timeout_s + 20.0,
            )
            if not res.get("ok") and (not dispatched or "lan direct" in str(res.get("error") or "").lower()):
                self._drop_peer(peer)
                return None

            with self.lock:
                grant_state = dict(self._upload_grants.get(grant_id) or {})

            if not res.get("ok"):
                self.audit_async(
                    peer=peer,
                    action="download_remote_file",
                    ok=False,
                    status="error",
                    duration_ms=int((time.time() - t0) * 1000),
                    request_meta={"remote_path": remote_path},
                    response_meta={"error": str(res.get("error") or "")[:4096]},
                    session_id=session_id,
                )
                return _mcp_tool_response(req_id, {"ok": False, "error": res.get("error", "download failed")}, is_error=True, raw=cfg.raw)

            if not grant_state.get("completed") or grant_state.get("error"):
                err_msg = grant_state.get("error") or "direct upload did not complete"
                return _mcp_tool_response(req_id, {"ok": False, "error": err_msg}, is_error=True, raw=cfg.raw)

            actual_sha = str(grant_state.get("sha256") or "")
            agent_sha = str(res.get("sha256") or "").strip().lower()
            if agent_sha and actual_sha and agent_sha != actual_sha:
                return _mcp_tool_response(
                    req_id,
                    {"ok": False, "error": f"sha256 mismatch: expected {agent_sha}, got {actual_sha}"},
                    is_error=True,
                    raw=cfg.raw,
                )

            os.replace(tmp_path, dest_path)
            tmp_path = ""
            total_bytes = int(grant_state.get("size_bytes") or 0)
            self.audit_async(
                peer=peer,
                action="download_remote_file",
                ok=True,
                status="ok",
                duration_ms=int((time.time() - t0) * 1000),
                request_meta={"remote_path": remote_path},
                response_meta={"bytes": total_bytes, "sha256": actual_sha},
                session_id=session_id,
            )
            res_data = {
                "ok": True,
                "target": peer.target_name,
                "agent_id": peer.agent_id,
                "transport": "lan_direct",
                "remote_path": remote_path,
                "local_path": dest_path,
                "bytes_downloaded": total_bytes,
                "sha256": actual_sha,
            }
            return _mcp_tool_response(req_id, res_data, is_error=False, raw=cfg.raw)
        finally:
            with self.lock:
                self._upload_grants.pop(grant_id, None)
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass


def _handle_upload_local_file(
    mcp_url: str,
    token: str,
    req_id: object,
    arguments: dict,
    ssl_ctx: ssl.SSLContext | None,
    cfg: BridgeConfig,
    session_id: str = "",
) -> dict:
    target = str(arguments.get("target") or "").strip()
    local_path = str(arguments.get("local_path") or "").strip()
    remote_path = str(arguments.get("remote_path") or "").strip()
    chmod_str = str(arguments.get("chmod") or "").strip()
    try:
        timeout_s = max(10, min(600, int(arguments.get("timeout_seconds", 120))))
    except (TypeError, ValueError):
        timeout_s = 120

    if not target:
        return _mcp_tool_response(req_id, {"ok": False, "error": "target is required"}, is_error=True, raw=cfg.raw)
    if not local_path:
        return _mcp_tool_response(req_id, {"ok": False, "error": "local_path is required"}, is_error=True, raw=cfg.raw)
    if not remote_path:
        return _mcp_tool_response(req_id, {"ok": False, "error": "remote_path is required"}, is_error=True, raw=cfg.raw)

    expanded = os.path.expanduser(local_path)
    if not os.path.isfile(expanded):
        return _mcp_tool_response(
            req_id,
            {"ok": False, "error": f"local file not found: {local_path}"},
            is_error=True,
            raw=cfg.raw,
        )

    file_size = os.path.getsize(expanded)
    hub_base = mcp_url[:-4] if mcp_url.endswith("/mcp") else mcp_url.rstrip("/")
    qs = urllib.parse.urlencode(
        {
            "target": target,
            "remote_path": remote_path,
            "chmod": chmod_str,
            "timeout_seconds": str(timeout_s),
            "filename": os.path.basename(expanded),
        }
    )
    conn, req_target = _open_http_connection(f"{hub_base}/api/admin/upload_stream?{qs}", timeout_s + 30, ssl_ctx)
    try:
        conn.putrequest("POST", req_target)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(file_size))
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "application/json")
        conn.putheader("X-Ops-Source", "mcp")
        if session_id:
            conn.putheader("Mcp-Session-Id", session_id)
        if token:
            conn.putheader("Authorization", f"Bearer {token}")
        conn.endheaders()

        with open(expanded, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                try:
                    conn.send(chunk)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    break

        resp = conn.getresponse()
        raw_body = resp.read().decode("utf-8", errors="replace").strip()
        try:
            data = json.loads(raw_body) if raw_body else {}
        except Exception:
            data = {"ok": False, "error": raw_body or f"HTTP {resp.status}"}
        if not isinstance(data, dict):
            data = {"ok": False, "error": str(data)}
        is_err = resp.status >= 400 or not bool(data.get("ok", False))
        return _mcp_tool_response(req_id, data, is_error=is_err, raw=cfg.raw)
    except Exception as exc:
        return _mcp_tool_response(req_id, {"ok": False, "error": f"stream upload failed: {exc}"}, is_error=True, raw=cfg.raw)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _handle_download_remote_file(
    mcp_url: str,
    token: str,
    req_id: object,
    arguments: dict,
    ssl_ctx: ssl.SSLContext | None,
    cfg: BridgeConfig,
) -> dict:
    target = str(arguments.get("target") or "").strip()
    remote_path = str(arguments.get("remote_path") or "").strip()
    local_path = str(arguments.get("local_path") or "").strip()
    overwrite = bool(arguments.get("overwrite", False))
    try:
        timeout_s = max(10, min(600, int(arguments.get("timeout_seconds", 120))))
    except (TypeError, ValueError):
        timeout_s = 120

    if not target:
        return _mcp_tool_response(req_id, {"ok": False, "error": "target is required"}, is_error=True, raw=cfg.raw)
    if not remote_path:
        return _mcp_tool_response(req_id, {"ok": False, "error": "remote_path is required"}, is_error=True, raw=cfg.raw)

    remote_base = os.path.basename(remote_path.replace("\\", "/").rstrip("/")) or "download.bin"
    safe_base = _sanitize_name(remote_base, fallback="download.bin", max_len=80)

    if local_path:
        expanded = os.path.expanduser(local_path)
        if os.path.isdir(expanded):
            dest_path = os.path.abspath(os.path.join(expanded, safe_base))
        else:
            dest_path = os.path.abspath(expanded)
        if os.path.exists(dest_path) and not overwrite:
            return _mcp_tool_response(
                req_id,
                {"ok": False, "error": f"local file already exists (set overwrite=true to replace): {dest_path}"},
                is_error=True,
                raw=cfg.raw,
            )
    else:
        dl_dir = cfg.download_dir or _default_download_dir()
        _ensure_private_dir(dl_dir)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = _sanitize_name(target, fallback="target", max_len=36)
        dest_path = os.path.abspath(os.path.join(dl_dir, f"{ts}_{safe_target}_{safe_base}"))

    parent = os.path.dirname(dest_path)
    if parent:
        try:
            os.makedirs(parent, exist_ok=True)
        except OSError as exc:
            return _mcp_tool_response(req_id, {"ok": False, "error": f"cannot create local directory: {exc}"}, is_error=True, raw=cfg.raw)

    hub_base = mcp_url[:-4] if mcp_url.endswith("/mcp") else mcp_url.rstrip("/")
    qs = urllib.parse.urlencode(
        {
            "target": target,
            "remote_path": remote_path,
            "timeout_seconds": str(timeout_s),
        }
    )
    conn, req_target = _open_http_connection(f"{hub_base}/api/admin/download_stream?{qs}", timeout_s + 30, ssl_ctx)
    tmp_path = ""
    try:
        conn.putrequest("GET", req_target)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "application/octet-stream, application/json")
        conn.putheader("X-Ops-Source", "mcp")
        if token:
            conn.putheader("Authorization", f"Bearer {token}")
        conn.endheaders()

        resp = conn.getresponse()
        if resp.status != 200:
            raw_err = resp.read().decode("utf-8", errors="replace").strip()
            try:
                err_data = json.loads(raw_err) if raw_err else {}
            except Exception:
                err_data = {"ok": False, "error": raw_err or f"HTTP {resp.status}"}
            if not isinstance(err_data, dict):
                err_data = {"ok": False, "error": str(err_data)}
            err_data.setdefault("ok", False)
            return _mcp_tool_response(req_id, err_data, is_error=True, raw=cfg.raw)

        expected_sha256 = (resp.getheader("X-File-SHA256") or "").strip().lower()
        resolved_target = urllib.parse.unquote(resp.getheader("X-Target") or "") or target
        agent_id = (resp.getheader("X-Agent-Id") or "").strip()

        tmp_name = f".{os.path.basename(dest_path)}.ops-dl-tmp.{os.getpid()}.{secrets.token_hex(4)}"
        tmp_path = os.path.join(parent, tmp_name) if parent else tmp_name

        hasher = hashlib.sha256()
        total_bytes = 0
        with open(tmp_path, "wb") as fh:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                fh.write(chunk)
                total_bytes += len(chunk)

        actual_sha256 = hasher.hexdigest()
        if expected_sha256 and actual_sha256 != expected_sha256:
            return _mcp_tool_response(
                req_id,
                {"ok": False, "error": f"sha256 mismatch: expected {expected_sha256}, got {actual_sha256}"},
                is_error=True,
                raw=cfg.raw,
            )

        os.replace(tmp_path, dest_path)
        tmp_path = ""
        res_data = {
            "ok": True,
            "target": resolved_target,
            "agent_id": agent_id,
            "remote_path": remote_path,
            "local_path": dest_path,
            "bytes_downloaded": total_bytes,
            "sha256": actual_sha256,
        }
        return _mcp_tool_response(req_id, res_data, is_error=False, raw=cfg.raw)
    except Exception as exc:
        return _mcp_tool_response(req_id, {"ok": False, "error": f"stream download failed: {exc}"}, is_error=True, raw=cfg.raw)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        try:
            conn.close()
        except Exception:
            pass


def _get_tool_call_name(msg: object) -> str:
    if not isinstance(msg, dict) or msg.get("method") != "tools/call":
        return ""
    params = msg.get("params")
    if isinstance(params, dict):
        return str(params.get("name") or "")
    return ""


def _forward(
    url: str,
    token: str,
    session_id: str,
    payload: dict | list,
    ssl_ctx: ssl.SSLContext | None,
) -> tuple[int, dict | list | None, str]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json, text/event-stream",
        "Accept-Encoding": "gzip",
        "User-Agent": USER_AGENT,
    }
    if len(body) >= 2048:
        compressed = gzip.compress(body, compresslevel=5)
        if len(compressed) < len(body):
            body = compressed
            headers["Content-Encoding"] = "gzip"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if session_id:
        headers["Mcp-Session-Id"] = session_id

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=130, context=ssl_ctx) as resp:
            new_sid = resp.headers.get("Mcp-Session-Id") or session_id
            raw_bytes = resp.read()
            if (resp.headers.get("Content-Encoding") or "").strip().lower() == "gzip" and raw_bytes:
                raw_bytes = gzip.decompress(raw_bytes)
            raw = raw_bytes.decode("utf-8", errors="replace").strip()
            if resp.status == 202 or not raw:
                return resp.status, None, new_sid
            return resp.status, json.loads(raw), new_sid
    except urllib.error.HTTPError as exc:
        raw_bytes = exc.read()
        if (exc.headers.get("Content-Encoding") or "").strip().lower() == "gzip" and raw_bytes:
            try:
                raw_bytes = gzip.decompress(raw_bytes)
            except Exception:
                pass
        raw = raw_bytes.decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = None
        return exc.code, parsed, session_id


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="Stdio bridge for Ops MCP Hub")
    parser.add_argument("--url", default=os.environ.get("MCP_HUB_URL", ""))
    parser.add_argument("--token", default=os.environ.get("MCP_HUB_TOKEN", ""))
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument(
        "--raw",
        action="store_true",
        default=_env_truthy("MCP_BRIDGE_RAW"),
        help="Disable output compaction/spilling and pass Hub JSON responses through untouched.",
    )
    parser.add_argument(
        "--spill-bytes",
        type=int,
        default=None,
        help="Override auto-spill threshold in bytes for exec_cmd/read_file (0 to disable).",
    )
    parser.add_argument(
        "--output-dir",
        default=_default_output_dir(),
        help="Directory for auto-spilled oversized exec_cmd/read_file outputs.",
    )
    parser.add_argument(
        "--download-dir",
        default=_default_download_dir(),
        help="Default directory for download_remote_file when local_path is omitted.",
    )
    parser.add_argument(
        "--all-tools",
        action="store_true",
        default=_env_truthy("MCP_BRIDGE_ALL_TOOLS"),
        help="Expose all Hub tools in tools/list (do not hide push_staged_file).",
    )
    parser.add_argument(
        "--tools-profile",
        choices=("full", "core"),
        default=(os.environ.get("MCP_BRIDGE_TOOLS_PROFILE") or "full").strip().lower() or "full",
        help="Tool set exposed in tools/list: 'full' (default, hides only push_staged_file) or 'core' (9 high-frequency ops tools).",
    )
    lan_default = (os.environ.get("MCP_BRIDGE_LAN_DIRECT") or "1").strip().lower() not in ("0", "false", "no", "off")
    parser.add_argument(
        "--lan-direct",
        dest="lan_direct",
        action="store_true",
        default=lan_default,
        help="Enable automatic LAN-direct bypass for targets on the same network (default: enabled).",
    )
    parser.add_argument(
        "--no-lan-direct",
        dest="lan_direct",
        action="store_false",
        help="Disable LAN-direct bypass and always relay all traffic through Hub.",
    )
    parser.add_argument(
        "--lan-direct-port",
        type=int,
        default=int((os.environ.get("MCP_BRIDGE_LAN_DIRECT_PORT") or "0").strip() or "0"),
        help="Local TCP port for LAN-direct listener (0 = auto ephemeral port; set fixed port e.g. 18787 for Windows firewall rule).",
    )
    parser.add_argument(
        "--lan-direct-host",
        default=(os.environ.get("MCP_BRIDGE_LAN_DIRECT_HOST") or "").strip(),
        help="Optional explicit local LAN IPv4 advertised to same-network agents.",
    )
    parser.add_argument(
        "--lan-direct-subnets",
        default=(os.environ.get("MCP_BRIDGE_LAN_DIRECT_SUBNETS") or "").strip(),
        help="Optional comma-separated routable private CIDRs considered same-network (e.g. '10.0.0.0/8,172.16.0.0/12').",
    )
    args = parser.parse_args(argv)

    url = args.url.strip()
    if not url:
        sys.stderr.write("Error: --url or MCP_HUB_URL is required\n")
        return 1
    if not url.endswith("/mcp"):
        url = url.rstrip("/") + "/mcp"

    exec_spill = DEFAULT_EXEC_SPILL_BYTES
    read_spill = DEFAULT_READ_SPILL_BYTES
    spill_override = args.spill_bytes
    if spill_override is None:
        env_spill = (os.environ.get("MCP_BRIDGE_SPILL_BYTES") or "").strip()
        if env_spill:
            try:
                spill_override = int(env_spill)
            except ValueError:
                spill_override = None
    if spill_override is not None:
        exec_spill = max(0, int(spill_override))
        read_spill = max(0, int(spill_override))

    extra_subnets = tuple(s.strip() for s in str(args.lan_direct_subnets or "").split(",") if s.strip())
    cfg = BridgeConfig(
        raw=bool(args.raw),
        exec_spill_bytes=exec_spill,
        read_spill_bytes=read_spill,
        output_dir=os.path.expanduser(args.output_dir),
        download_dir=os.path.expanduser(args.download_dir),
        all_tools=bool(args.all_tools),
        tools_profile=str(args.tools_profile or "full"),
        lan_direct=bool(args.lan_direct),
        lan_direct_port=max(0, min(65535, int(args.lan_direct_port or 0))),
        lan_direct_host=str(args.lan_direct_host or "").strip(),
        lan_direct_subnets=extra_subnets,
    )

    ssl_ctx = None
    if args.insecure:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    hub_base = url[:-4] if url.endswith("/mcp") else url.rstrip("/")
    direct_mgr = LanDirectManager(hub_base=hub_base, hub_token=args.token.strip(), ssl_ctx=ssl_ctx, cfg=cfg)

    session_id = ""
    stdin_buf = getattr(sys.stdin, "buffer", None)
    try:
        while True:
            if stdin_buf is not None:
                raw_bytes = stdin_buf.readline()
                if not raw_bytes:
                    break
                line = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
            else:
                raw_line = sys.stdin.readline()
                if not raw_line:
                    break
                line = raw_line.lstrip("\ufeff").strip()

            if not line:
                continue
            try:
                payload = json.loads(line)
            except Exception as exc:
                _write_stdout({
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                })
                continue

            req_id = payload.get("id") if isinstance(payload, dict) else None
            req_method = payload.get("method") if isinstance(payload, dict) else None
            tool_name = _get_tool_call_name(payload)
            try:
                if tool_name in ("upload_local_file", "download_remote_file"):
                    if req_id is not None:
                        args_obj = (payload.get("params") or {}).get("arguments") or {}
                        if not isinstance(args_obj, dict):
                            _write_stdout({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {"code": -32602, "message": "arguments must be an object"},
                            })
                        elif tool_name == "upload_local_file":
                            direct_resp = direct_mgr.handle_upload_local_file(req_id, args_obj, session_id, cfg)
                            if direct_resp is not None:
                                _write_stdout(direct_resp)
                            else:
                                _write_stdout(
                                    _handle_upload_local_file(
                                        url,
                                        args.token.strip(),
                                        req_id,
                                        args_obj,
                                        ssl_ctx,
                                        cfg,
                                        session_id=session_id,
                                    )
                                )
                        else:
                            direct_resp = direct_mgr.handle_download_remote_file(req_id, args_obj, session_id, cfg)
                            if direct_resp is not None:
                                _write_stdout(direct_resp)
                            else:
                                _write_stdout(
                                    _handle_download_remote_file(url, args.token.strip(), req_id, args_obj, ssl_ctx, cfg)
                                )
                    continue

                if req_method == "tools/call" and req_id is not None and tool_name in ("exec_cmd", "read_file", "patch_file", "upload_file"):
                    args_obj = (payload.get("params") or {}).get("arguments") or {}
                    if isinstance(args_obj, dict):
                        direct_resp = direct_mgr.handle_tool_call(tool_name, req_id, args_obj, session_id, cfg)
                        if direct_resp is not None:
                            _write_stdout(direct_resp)
                            continue

                status, resp_data, session_id = _forward(url, args.token.strip(), session_id, payload, ssl_ctx)
                if req_method == "tools/call" and tool_name in ("disconnect_target", "rename_target"):
                    args_obj = (payload.get("params") or {}).get("arguments") or {}
                    if isinstance(args_obj, dict):
                        direct_mgr.invalidate_target(str(args_obj.get("target") or ""))
                if resp_data is not None and _is_jsonrpc_message(resp_data):
                    if isinstance(resp_data, dict):
                        if req_method == "initialize":
                            resp_data = _transform_initialize_response(resp_data, cfg)
                        elif req_method == "tools/list":
                            resp_data = _transform_tools_list_response(resp_data, cfg)
                        elif req_method == "tools/call" and tool_name:
                            resp_data = _transform_tool_call_response(tool_name, resp_data, cfg)
                    _write_stdout(resp_data)
                elif status >= 400 and req_id is not None:
                    err_msg = f"Hub returned HTTP {status}"
                    if isinstance(resp_data, dict):
                        detail = resp_data.get("error") or " - ".join(
                            str(resp_data[k]).strip() for k in ("title", "detail", "message") if resp_data.get(k)
                        )
                        if detail:
                            err_msg = f"Hub returned HTTP {status}: {detail}"
                    _write_stdout({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": err_msg},
                    })
            except Exception as exc:
                if req_id is not None:
                    _write_stdout({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": f"Bridge error: {exc}"},
                    })
    finally:
        direct_mgr.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
