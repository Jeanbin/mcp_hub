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
import http.client
import json
import os
import re
import secrets
import ssl
import sys
import tempfile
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

    cfg = BridgeConfig(
        raw=bool(args.raw),
        exec_spill_bytes=exec_spill,
        read_spill_bytes=read_spill,
        output_dir=os.path.expanduser(args.output_dir),
        download_dir=os.path.expanduser(args.download_dir),
        all_tools=bool(args.all_tools),
        tools_profile=str(args.tools_profile or "full"),
    )

    ssl_ctx = None
    if args.insecure:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    session_id = ""
    stdin_buf = getattr(sys.stdin, "buffer", None)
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
                        _write_stdout(
                            _handle_download_remote_file(url, args.token.strip(), req_id, args_obj, ssl_ctx, cfg)
                        )
                continue

            status, resp_data, session_id = _forward(url, args.token.strip(), session_id, payload, ssl_ctx)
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
