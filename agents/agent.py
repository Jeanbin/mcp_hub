#!/usr/bin/env python3
"""Zero-dependency outbound remote agent (Python 3.6+ stdlib)."""

import argparse
import base64
import getpass
import gzip
import hashlib
import http.client
import ipaddress
import json
import locale
import os
import platform
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request


USER_AGENT = "ops-agent/1.0"
_STOP_REQUESTED = False
_LOG_FILE = ""


def _log_line(msg: str, is_err: bool = False) -> None:
    stream = sys.stderr if is_err else sys.stdout
    try:
        print(msg, file=stream, flush=True)
    except Exception:
        pass
    if _LOG_FILE:
        try:
            with open(_LOG_FILE, "a", encoding="utf-8", errors="replace") as fh:
                fh.write(msg + "\n")
        except Exception:
            pass


def _handle_signal(_signum, _frame):
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def _extract_error_message(resp: object, raw_err: str) -> str:
    if isinstance(resp, dict):
        err = resp.get("error")
        if err:
            return str(err)
        parts = [str(resp[k]).strip() for k in ("title", "detail", "message") if resp.get(k)]
        if parts:
            return " - ".join(parts)
    raw_clean = (raw_err or "").strip()
    return raw_clean or "unknown error"


def _http_json(
    url: str,
    method: str = "GET",
    payload: Optional[dict] = None,
    token: str = "",
    timeout: float = 35,
    ssl_ctx: Optional[ssl.SSLContext] = None,
) -> Tuple[int, Optional[dict], str]:
    headers = {
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "User-Agent": USER_AGENT,
    }
    data: Optional[bytes] = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
        if len(data) >= 2048:
            compressed = gzip.compress(data, compresslevel=5)
            if len(compressed) < len(data):
                data = compressed
                headers["Content-Encoding"] = "gzip"
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            raw_bytes = resp.read()
            if (resp.headers.get("Content-Encoding") or "").strip().lower() == "gzip" and raw_bytes:
                raw_bytes = gzip.decompress(raw_bytes)
            raw = raw_bytes.decode("utf-8", errors="replace")
            if not raw:
                return resp.status, None, ""
            try:
                return resp.status, json.loads(raw), ""
            except Exception:
                return resp.status, None, raw
    except urllib.error.HTTPError as exc:
        raw_bytes = exc.read()
        if (exc.headers.get("Content-Encoding") or "").strip().lower() == "gzip" and raw_bytes:
            try:
                raw_bytes = gzip.decompress(raw_bytes)
            except Exception:
                pass
        raw = raw_bytes.decode("utf-8", errors="replace")
        parsed = None
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = None
        return exc.code, parsed, raw
    except Exception as exc:
        return 0, None, str(exc)


def _decode_bytes(data: bytes) -> str:
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        if os.name == "nt":
            seen: Set[str] = set()
            for enc in ("mbcs", locale.getpreferredencoding(False), "gb18030"):
                if not enc:
                    continue
                low = enc.lower()
                if low in seen or low in ("utf-8", "utf8"):
                    continue
                seen.add(low)
                try:
                    return data.decode(enc)
                except Exception:
                    continue
        return data.decode("utf-8", errors="replace")


def _truncate_bytes(data: bytes, max_bytes: int) -> Tuple[str, bool]:
    if len(data) <= max_bytes:
        return _decode_bytes(data), False
    chunk = data[:max_bytes]
    try:
        data.decode("utf-8")
        return chunk.decode("utf-8", errors="replace"), True
    except UnicodeDecodeError:
        return _decode_bytes(chunk), True


def _find_powershell_bin() -> str:
    for name in ("pwsh", "powershell"):
        found = shutil.which(name)
        if found:
            return found
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    candidate = os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if os.path.isfile(candidate):
        return candidate
    return "powershell.exe"


def _build_windows_shell_cmd(cmd: str) -> List[str]:
    wrapped = "\n".join([
        "try { [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}",
        "try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}",
        "$OutputEncoding = New-Object System.Text.UTF8Encoding($false)",
        "$global:LASTEXITCODE = 0",
        cmd,
        "$__ops_ok = $?",
        "if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) { exit $global:LASTEXITCODE }",
        "if (-not $__ops_ok) { exit 1 }",
        "exit 0",
    ])
    encoded = base64.b64encode(wrapped.encode("utf-16le")).decode("ascii")
    return [
        _find_powershell_bin(),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        encoded,
    ]


def _kill_process_tree(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _filter_text_lines(text: str, grep_text: str, tail_lines: Optional[int]) -> str:
    if not text or (not grep_text and tail_lines is None):
        return text
    lines = text.splitlines(keepends=True)
    if grep_text:
        lines = [ln for ln in lines if grep_text in ln]
    if tail_lines is not None and tail_lines > 0 and len(lines) > tail_lines:
        lines = lines[-tail_lines:]
    return "".join(lines)


def _exec_cmd(task: dict) -> dict:
    cmd = str(task.get("cmd") or "")
    timeout_s = max(1, min(120, int(task.get("timeout_seconds", 30))))
    max_bytes = max(512, min(262144, int(task.get("max_bytes", 32768))))
    cwd = str(task.get("cwd") or "").strip() or None
    grep_text = str(task.get("grep") or "")
    tail_lines: Optional[int] = None
    if task.get("tail_lines") is not None:
        try:
            tail_lines = max(1, min(5000, int(task["tail_lines"])))
        except (TypeError, ValueError):
            tail_lines = None

    if cwd and not os.path.isdir(cwd):
        return {"ok": False, "exit_code": 1, "error": f"cwd does not exist: {cwd}"}

    shell_cmd = _build_windows_shell_cmd(cmd) if os.name == "nt" else ["/bin/sh", "-c", cmd]
    popen_kwargs: dict = {
        "cwd": cwd,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    proc: Optional[subprocess.Popen] = None
    try:
        proc = subprocess.Popen(shell_cmd, **popen_kwargs)
        stdout_bytes, stderr_bytes = proc.communicate(timeout=timeout_s)
        filtered = False
        if grep_text or tail_lines is not None:
            stdout_bytes = _filter_text_lines(_decode_bytes(stdout_bytes or b""), grep_text, tail_lines).encode("utf-8", errors="replace")
            stderr_bytes = _filter_text_lines(_decode_bytes(stderr_bytes or b""), grep_text, tail_lines).encode("utf-8", errors="replace")
            filtered = True
        half = max(256, max_bytes // 2)
        out_str, out_trunc = _truncate_bytes(stdout_bytes or b"", max_bytes)
        remaining = max(256, max_bytes - len(out_str.encode("utf-8", errors="replace")))
        err_str, err_trunc = _truncate_bytes(stderr_bytes or b"", min(half, remaining) if out_trunc else remaining)
        res = {
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "stdout": out_str,
            "stderr": err_str,
            "truncated": out_trunc or err_trunc,
        }
        if filtered:
            res["filtered"] = True
        return res
    except subprocess.TimeoutExpired:
        out_bytes = b""
        err_bytes = b""
        if proc is not None:
            _kill_process_tree(proc)
            try:
                out_bytes, err_bytes = proc.communicate(timeout=3)
            except Exception:
                pass
        out_str, _ = _truncate_bytes(out_bytes or b"", max_bytes // 2)
        err_str, _ = _truncate_bytes(err_bytes or b"", max_bytes // 2)
        return {
            "ok": False,
            "exit_code": 124,
            "stdout": out_str,
            "stderr": err_str,
            "truncated": True,
            "error": f"command timed out after {timeout_s}s",
        }
    except Exception as exc:
        return {"ok": False, "exit_code": 1, "error": str(exc)}


def _read_file(task: dict) -> dict:
    path = str(task.get("path") or "").strip()
    if not path:
        return {"ok": False, "error": "path is required"}
    if not os.path.isfile(path):
        return {"ok": False, "error": f"file not found: {path}"}

    tail_lines = max(1, min(5000, int(task.get("tail_lines", 200))))
    start_line = task.get("start_line")
    end_line = task.get("end_line")
    grep_text = str(task.get("grep") or "")
    max_bytes = max(512, min(262144, int(task.get("max_bytes", 65536))))

    try:
        with open(path, "rb") as fh:
            raw_text = _decode_bytes(fh.read())
        lines = raw_text.splitlines(keepends=True)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    total_lines = len(lines)
    numbered = list(enumerate(lines, start=1))
    if start_line is not None or end_line is not None:
        s_idx = max(1, int(start_line or 1)) - 1
        e_idx = int(end_line) if end_line is not None else total_lines
        selected_pairs = numbered[s_idx:e_idx]
        if grep_text:
            selected_pairs = [(ln_no, ln) for ln_no, ln in selected_pairs if grep_text in ln]
    else:
        filtered = [(ln_no, ln) for ln_no, ln in numbered if grep_text in ln] if grep_text else numbered
        selected_pairs = filtered[-tail_lines:]

    selected = [ln for _, ln in selected_pairs]
    ret_start = selected_pairs[0][0] if selected_pairs else None
    ret_end = selected_pairs[-1][0] if selected_pairs else None

    joined = "".join(selected)
    raw_bytes = joined.encode("utf-8", errors="replace")
    truncated = len(raw_bytes) > max_bytes
    if truncated:
        content = raw_bytes[-max_bytes:].decode("utf-8", errors="replace")
    else:
        content = joined

    out: dict = {
        "ok": True,
        "path": path,
        "total_lines": total_lines,
        "returned_lines": len(selected),
        "truncated": truncated,
        "content": content,
    }
    if ret_start is not None and ret_end is not None:
        out["start_line"] = ret_start
        out["end_line"] = ret_end
    return out


def _patch_file(task: dict) -> dict:
    remote_path = str(task.get("remote_path") or "").strip()
    if not remote_path:
        return {"ok": False, "error": "remote_path is required"}
    if not os.path.isfile(remote_path):
        return {"ok": False, "error": f"file not found: {remote_path}"}
    old_text = str(task.get("old_text") or "")
    new_text = str(task.get("new_text") or "")
    replace_all = bool(task.get("replace_all", False))
    create_backup = bool(task.get("create_backup", False))
    if not old_text:
        return {"ok": False, "error": "old_text must be non-empty"}

    tmp_path = ""
    try:
        orig_mode = os.stat(remote_path).st_mode & 0o7777
        with open(remote_path, "rb") as fh:
            orig_bytes = fh.read()
        content = _decode_bytes(orig_bytes)
        count = content.count(old_text)
        if count == 0:
            return {"ok": False, "error": f"old_text not found in {remote_path}"}
        if count > 1 and not replace_all:
            return {
                "ok": False,
                "error": f"old_text matched {count} times in {remote_path}; provide more context or set replace_all=true",
            }
        updated = content.replace(old_text, new_text) if replace_all else content.replace(old_text, new_text, 1)
        replacements = count if replace_all else 1
        new_bytes = updated.encode("utf-8")

        backup_path = ""
        if create_backup:
            backup_path = f"{remote_path}.bak"
            with open(backup_path, "wb") as bfh:
                bfh.write(orig_bytes)

        abs_target = os.path.abspath(remote_path)
        parent = os.path.dirname(abs_target) or "."
        tmp_path = os.path.join(parent, f".{os.path.basename(abs_target)}.ops-patch.{os.getpid()}.{secrets.token_hex(4)}")
        with open(tmp_path, "wb") as tfh:
            tfh.write(new_bytes)
        if os.name != "nt":
            try:
                os.chmod(tmp_path, orig_mode)
            except OSError:
                pass
        os.replace(tmp_path, abs_target)
        tmp_path = ""

        out: dict = {
            "ok": True,
            "remote_path": remote_path,
            "replacements": replacements,
            "bytes_written": len(new_bytes),
        }
        if backup_path:
            out["backup_path"] = backup_path
        return out
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _upload_file(task: dict) -> dict:
    remote_path = str(task.get("remote_path") or "").strip()
    if not remote_path:
        return {"ok": False, "error": "remote_path is required"}

    content = str(task.get("content") or "")
    is_b64 = bool(task.get("is_base64", False))
    chmod_str = str(task.get("chmod") or "").strip()

    try:
        parent = os.path.dirname(os.path.abspath(remote_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        if is_b64:
            raw = base64.b64decode(content.encode("ascii"))
        else:
            raw = content.encode("utf-8")
        with open(remote_path, "wb") as fh:
            fh.write(raw)
        if chmod_str and os.name != "nt":
            os.chmod(remote_path, int(chmod_str, 8))
        return {
            "ok": True,
            "remote_path": remote_path,
            "bytes_written": len(raw),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _fetch_file(
    task: dict,
    hub: str,
    agent_id: str,
    agent_token: str,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    api_prefix: str = "/api/agent",
) -> dict:
    remote_path = str(task.get("remote_path") or "").strip()
    file_id = str(task.get("file_id") or "").strip()
    dl_token = str(task.get("download_token") or "").strip()
    expected_sha256 = str(task.get("sha256") or "").strip().lower()
    chmod_str = str(task.get("chmod") or "").strip()
    timeout_s = max(10, min(600, int(task.get("timeout_seconds", 120))))

    if not remote_path:
        return {"ok": False, "error": "remote_path is required"}
    if not file_id or not dl_token:
        return {"ok": False, "error": "file_id and download_token are required"}

    abs_target = os.path.abspath(remote_path)
    parent = os.path.dirname(abs_target)
    tmp_path = ""
    try:
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_name = f".{os.path.basename(abs_target)}.ops-tmp.{os.getpid()}.{secrets.token_hex(4)}"
        tmp_path = os.path.join(parent, tmp_name) if parent else tmp_name

        qs = urllib.parse.urlencode({"id": agent_id, "file_id": file_id, "token": dl_token})
        url = f"{hub}{api_prefix}/file?{qs}"
        headers = {
            "User-Agent": USER_AGENT,
            "Authorization": f"Bearer {agent_token}",
        }
        req = urllib.request.Request(url, headers=headers, method="GET")
        hasher = hashlib.sha256()
        total_bytes = 0
        with urllib.request.urlopen(req, timeout=timeout_s, context=ssl_ctx) as resp:
            if resp.status != 200:
                return {"ok": False, "error": f"hub download failed with HTTP {resp.status}"}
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
            return {
                "ok": False,
                "error": f"sha256 mismatch: expected {expected_sha256}, got {actual_sha256}",
            }

        if chmod_str and os.name != "nt":
            os.chmod(tmp_path, int(chmod_str, 8))
        os.replace(tmp_path, abs_target)
        tmp_path = ""
        return {
            "ok": True,
            "remote_path": remote_path,
            "bytes_written": total_bytes,
            "sha256": actual_sha256,
        }
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace").strip()
        return {"ok": False, "error": f"HTTP {exc.code}: {err_body or exc.reason}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _push_file(
    task: dict,
    hub: str,
    agent_id: str,
    agent_token: str,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    api_prefix: str = "/api/agent",
) -> dict:
    remote_path = str(task.get("remote_path") or "").strip()
    grant_id = str(task.get("grant_id") or "").strip()
    up_token = str(task.get("upload_token") or "").strip()
    timeout_s = max(10, min(600, int(task.get("timeout_seconds", 120))))
    try:
        max_bytes = max(1, int(task.get("max_bytes") or 0))
    except (TypeError, ValueError):
        max_bytes = 0

    if not remote_path:
        return {"ok": False, "error": "remote_path is required"}
    if not grant_id or not up_token:
        return {"ok": False, "error": "grant_id and upload_token are required"}
    if not os.path.isfile(remote_path):
        return {"ok": False, "error": f"file not found: {remote_path}"}

    try:
        file_size = os.path.getsize(remote_path)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    if max_bytes and file_size > max_bytes:
        return {
            "ok": False,
            "error": f"file too large ({file_size} bytes, limit {max_bytes} bytes)",
        }

    qs = urllib.parse.urlencode({"id": agent_id, "grant_id": grant_id, "token": up_token})
    parsed = urllib.parse.urlparse(f"{hub}{api_prefix}/upload_file?{qs}")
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
    hasher = hashlib.sha256()
    total_sent = 0
    try:
        conn.putrequest("POST", req_target)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(file_size))
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "application/json")
        if agent_token:
            conn.putheader("Authorization", f"Bearer {agent_token}")
        conn.endheaders()

        with open(remote_path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                try:
                    conn.send(chunk)
                    total_sent += len(chunk)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    break

        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace").strip()
        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            data = {}
        if resp.status != 200 or not isinstance(data, dict) or not data.get("ok"):
            err_msg = _extract_error_message(data if isinstance(data, dict) else None, raw or f"HTTP {resp.status}")
            return {"ok": False, "error": f"HTTP {resp.status}: {err_msg}"}

        actual_sha256 = hasher.hexdigest()
        hub_sha256 = str(data.get("sha256") or "").strip().lower()
        if hub_sha256 and hub_sha256 != actual_sha256:
            return {
                "ok": False,
                "error": f"sha256 mismatch: local {actual_sha256}, hub {hub_sha256}",
            }
        return {
            "ok": True,
            "remote_path": remote_path,
            "bytes_sent": total_sent,
            "sha256": actual_sha256,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _is_loopback_hub(hub_url: str) -> bool:
    host = (urllib.parse.urlparse(hub_url).hostname or "").strip().lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _detect_lan_ips(hub_url: str = "") -> List[str]:
    include_loopback = _is_loopback_hub(hub_url)
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    found: List[str] = []
    seen: Set[str] = set()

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
        if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_reserved:
            return
        if addr.is_loopback and not include_loopback:
            return
        if not addr.is_loopback and not (addr.is_private or addr in cgnat):
            return
        norm = str(addr)
        if norm not in seen:
            seen.add(norm)
            found.append(norm)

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
            if info[4]:
                _add(str(info[4][0]))
    except OSError:
        pass

    if include_loopback:
        _add("127.0.0.1")
    return found[:8]


def _execute_standard_task(
    action: str,
    task: dict,
    base_url: str,
    agent_id: str,
    token: str,
    ssl_ctx: Optional[ssl.SSLContext],
    api_prefix: str = "/api/agent",
) -> dict:
    if action == "exec_cmd":
        return _exec_cmd(task)
    if action == "read_file":
        return _read_file(task)
    if action == "patch_file":
        return _patch_file(task)
    if action == "upload_file":
        return _upload_file(task)
    if action == "fetch_file":
        return _fetch_file(task, base_url, agent_id, token, ssl_ctx, api_prefix=api_prefix)
    if action == "push_file":
        return _push_file(task, base_url, agent_id, token, ssl_ctx, api_prefix=api_prefix)
    return {"ok": False, "error": f"unsupported action: {action}"}


class _DirectChannelManager:
    """Manages an optional LAN-direct polling thread alongside the primary Hub loop."""

    def __init__(self, agent_id: str, ssl_ctx: Optional[ssl.SSLContext], on_activity) -> None:
        self.agent_id = agent_id
        self.ssl_ctx = ssl_ctx
        self.on_activity = on_activity
        self._lock = threading.Lock()
        self._stop_event: Optional[threading.Event] = None
        self._thread: Optional[threading.Thread] = None

    def stop(self) -> None:
        with self._lock:
            if self._stop_event is not None:
                self._stop_event.set()
            self._stop_event = None
            self._thread = None

    def connect(self, task: dict) -> dict:
        raw_urls = task.get("direct_urls")
        direct_token = str(task.get("direct_token") or "").strip()
        try:
            lease_s = max(30, min(1800, int(task.get("lease_seconds") or 300)))
        except (TypeError, ValueError):
            lease_s = 300
        try:
            probe_ms = max(300, min(5000, int(task.get("probe_timeout_ms") or 1200)))
        except (TypeError, ValueError):
            probe_ms = 1200

        if not isinstance(raw_urls, list) or not raw_urls or not direct_token:
            return {"ok": False, "error": "invalid connect_direct parameters"}

        probe_timeout = max(0.3, probe_ms / 1000.0)
        matched_url = ""
        tried: List[str] = []
        for item in raw_urls[:8]:
            cand = str(item or "").strip().rstrip("/")
            if not cand:
                continue
            tried.append(cand)
            st, resp, _ = _http_json(
                f"{cand}/api/direct/hello",
                method="POST",
                payload={"agent_id": self.agent_id},
                token=direct_token,
                timeout=probe_timeout,
                ssl_ctx=self.ssl_ctx,
            )
            if st == 200 and isinstance(resp, dict) and resp.get("ok"):
                matched_url = cand
                break

        if not matched_url:
            return {"ok": False, "error": "direct_unreachable", "tried": tried}

        stop_ev = threading.Event()
        with self._lock:
            if self._stop_event is not None:
                self._stop_event.set()
            self._stop_event = stop_ev
            t = threading.Thread(
                target=self._run_loop,
                args=(matched_url, direct_token, lease_s, stop_ev),
                daemon=True,
            )
            self._thread = t
            t.start()

        _log_line(f"LAN_DIRECT_CONNECTED url={matched_url} lease={lease_s}s")
        return {"ok": True, "direct_url": matched_url}

    def _run_loop(self, direct_url: str, direct_token: str, lease_s: int, stop_ev: threading.Event) -> None:
        last_activity = time.monotonic()
        consecutive_errors = 0
        while not _STOP_REQUESTED and not stop_ev.is_set():
            if lease_s > 0 and (time.monotonic() - last_activity) >= lease_s:
                _log_line(f"LAN_DIRECT_IDLE_CLOSED url={direct_url}")
                break
            poll_status, poll_data, _ = _http_json(
                f"{direct_url}/api/direct/poll?id={urllib.parse.quote(self.agent_id)}&wait=25",
                method="GET",
                token=direct_token,
                timeout=35,
                ssl_ctx=self.ssl_ctx,
            )
            if _STOP_REQUESTED or stop_ev.is_set():
                break
            if poll_status == 204:
                consecutive_errors = 0
                continue
            if poll_status in (401, 410):
                _log_line(f"LAN_DIRECT_CLOSED status={poll_status}")
                break
            if poll_status != 200 or not isinstance(poll_data, dict):
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    _log_line(f"LAN_DIRECT_LOST url={direct_url}")
                    break
                time.sleep(min(2.0, consecutive_errors * 0.5))
                continue

            consecutive_errors = 0
            task = poll_data.get("task")
            if not isinstance(task, dict):
                continue
            last_activity = time.monotonic()
            self.on_activity()
            task_id = str(task.get("task_id") or "")
            action = str(task.get("action") or "")
            if action == "direct_close":
                _log_line("LAN_DIRECT_CLOSED_BY_BRIDGE")
                break
            result = _execute_standard_task(
                action,
                task,
                direct_url,
                self.agent_id,
                direct_token,
                self.ssl_ctx,
                api_prefix="/api/direct",
            )
            _http_json(
                f"{direct_url}/api/direct/result",
                method="POST",
                payload={"agent_id": self.agent_id, "task_id": task_id, "result": result},
                token=direct_token,
                timeout=20,
                ssl_ctx=self.ssl_ctx,
            )


def _cleanup_workdir(workdir: str) -> None:
    if not workdir:
        return
    try:
        abs_dir = os.path.abspath(workdir)
        if os.path.isdir(abs_dir) and os.path.basename(abs_dir).startswith("ops-agent-"):
            shutil.rmtree(abs_dir, ignore_errors=True)
            if os.name == "nt" and os.path.isdir(abs_dir):
                flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
                subprocess.Popen(
                    ["cmd.exe", "/d", "/c", f'ping -n 3 127.0.0.1 >nul & rmdir /s /q "{abs_dir}"'],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    creationflags=flags,
                )
    except Exception:
        pass


def main(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = argparse.ArgumentParser(description="Ops MCP Hub outbound Python agent")
    parser.add_argument("--hub", required=True)
    parser.add_argument("--code", required=True)
    parser.add_argument("--name", default="")
    parser.add_argument("--idle", type=int, default=None)
    parser.add_argument("--workdir", default="")
    parser.add_argument("--log-file", default="")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args(argv)

    global _LOG_FILE
    _LOG_FILE = (args.log_file or "").strip()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    hub = args.hub.rstrip("/")
    ssl_ctx = None
    if args.insecure:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USER", os.environ.get("USERNAME", "unknown"))

    reg_payload = {
        "code": args.code,
        "hostname": socket.gethostname(),
        "name": args.name,
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "runtime": f"python-{platform.python_version()}",
        "cwd": os.getcwd(),
        "user": user,
        "lan_ips": _detect_lan_ips(hub),
        "direct_capable": True,
    }
    if args.idle is not None:
        reg_payload["idle_minutes"] = args.idle

    status, resp, raw_err = _http_json(
        f"{hub}/api/agent/register?proto=json",
        method="POST",
        payload=reg_payload,
        timeout=15,
        ssl_ctx=ssl_ctx,
    )
    if status != 200 or not resp or not resp.get("ok"):
        err_msg = _extract_error_message(resp, raw_err)
        _log_line(f"REGISTER_FAILED status={status} error={err_msg}", is_err=True)
        return 1

    agent_id = resp["agent_id"]
    agent_token = resp["agent_token"]
    target_name = resp["target_name"]
    raw_idle = resp.get("idle_minutes")
    if raw_idle is None:
        raw_idle = 30 if args.idle is None else args.idle
    idle_minutes = int(raw_idle)
    idle_seconds = 0 if idle_minutes <= 0 else max(60, idle_minutes * 60)
    idle_label = "never" if idle_seconds <= 0 else f"{idle_minutes}m"

    _log_line(
        f"REGISTERED target={target_name} id={agent_id} runtime={reg_payload['runtime']} idle={idle_label}"
    )

    last_task_at = time.monotonic()
    consecutive_errors = 0

    def _touch_activity() -> None:
        nonlocal last_task_at
        last_task_at = time.monotonic()

    direct_mgr = _DirectChannelManager(agent_id=agent_id, ssl_ctx=ssl_ctx, on_activity=_touch_activity)

    try:
        while not _STOP_REQUESTED:
            if idle_seconds > 0 and (time.monotonic() - last_task_at) >= idle_seconds:
                _log_line(f"IDLE_TIMEOUT exiting after {idle_seconds}s")
                break

            poll_status, poll_data, _ = _http_json(
                f"{hub}/api/agent/poll?id={agent_id}&wait=25&proto=json",
                method="GET",
                token=agent_token,
                timeout=35,
                ssl_ctx=ssl_ctx,
            )

            if poll_status == 204:
                consecutive_errors = 0
                continue
            if poll_status in (401, 410):
                _log_line(f"DISCONNECTED status={poll_status}")
                break
            if poll_status != 200 or not isinstance(poll_data, dict):
                consecutive_errors += 1
                if idle_seconds > 0 and consecutive_errors >= 12:
                    _log_line("TOO_MANY_POLL_ERRORS exiting", is_err=True)
                    break
                time.sleep(min(30 if idle_seconds <= 0 else 10, consecutive_errors * 2))
                continue

            consecutive_errors = 0
            task = poll_data.get("task")
            if not isinstance(task, dict):
                continue

            last_task_at = time.monotonic()
            task_id = str(task.get("task_id") or "")
            action = str(task.get("action") or "")

            if action == "shutdown":
                direct_mgr.stop()
                _http_json(
                    f"{hub}/api/agent/result?proto=json",
                    method="POST",
                    payload={"agent_id": agent_id, "task_id": task_id, "result": {"ok": True, "stopping": True}},
                    token=agent_token,
                    timeout=10,
                    ssl_ctx=ssl_ctx,
                )
                _log_line("SHUTDOWN_BY_HUB exiting")
                break
            elif action == "connect_direct":
                result = direct_mgr.connect(task)
            elif action == "direct_close":
                direct_mgr.stop()
                result = {"ok": True}
            else:
                result = _execute_standard_task(
                    action,
                    task,
                    hub,
                    agent_id,
                    agent_token,
                    ssl_ctx,
                    api_prefix="/api/agent",
                )

            _http_json(
                f"{hub}/api/agent/result?proto=json",
                method="POST",
                payload={"agent_id": agent_id, "task_id": task_id, "result": result},
                token=agent_token,
                timeout=20,
                ssl_ctx=ssl_ctx,
            )
    finally:
        direct_mgr.stop()
        _cleanup_workdir(args.workdir)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
