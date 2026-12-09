#!/usr/bin/env python3
"""Stdio-to-Streamable-HTTP MCP bridge for local Antigravity / WorkBuddy clients."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


USER_AGENT = "ops-mcp-bridge/1.0"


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


def _mcp_tool_response(req_id: object, data: dict, is_error: bool = False) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}],
            "isError": is_error,
        },
    }


def _handle_upload_local_file(
    mcp_url: str,
    token: str,
    req_id: object,
    arguments: dict,
    ssl_ctx: ssl.SSLContext | None,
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
        return _mcp_tool_response(req_id, {"ok": False, "error": "target is required"}, is_error=True)
    if not local_path:
        return _mcp_tool_response(req_id, {"ok": False, "error": "local_path is required"}, is_error=True)
    if not remote_path:
        return _mcp_tool_response(req_id, {"ok": False, "error": "remote_path is required"}, is_error=True)

    expanded = os.path.expanduser(local_path)
    if not os.path.isfile(expanded):
        return _mcp_tool_response(
            req_id,
            {"ok": False, "error": f"local file not found: {local_path}"},
            is_error=True,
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
    parsed = urllib.parse.urlparse(f"{hub_base}/api/admin/upload_stream?{qs}")
    conn_timeout = timeout_s + 30
    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname or "127.0.0.1",
            parsed.port or 443,
            timeout=conn_timeout,
            context=ssl_ctx,
        )
    else:
        conn = http.client.HTTPConnection(
            parsed.hostname or "127.0.0.1",
            parsed.port or 80,
            timeout=conn_timeout,
        )

    req_target = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
    try:
        conn.putrequest("POST", req_target)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(file_size))
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "application/json")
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
                    # Server may have rejected early (e.g. readonly mode / 401); try reading response.
                    break

        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace").strip()
        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            data = {"ok": False, "error": raw or f"HTTP {resp.status}"}
        if not isinstance(data, dict):
            data = {"ok": False, "error": str(data)}
        is_err = resp.status >= 400 or not bool(data.get("ok", False))
        return _mcp_tool_response(req_id, data, is_error=is_err)
    except Exception as exc:
        return _mcp_tool_response(req_id, {"ok": False, "error": f"stream upload failed: {exc}"}, is_error=True)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _is_upload_local_file_call(msg: object) -> bool:
    if not isinstance(msg, dict):
        return False
    if msg.get("method") != "tools/call":
        return False
    params = msg.get("params")
    return isinstance(params, dict) and params.get("name") == "upload_local_file"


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
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if session_id:
        headers["Mcp-Session-Id"] = session_id

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=130, context=ssl_ctx) as resp:
            new_sid = resp.headers.get("Mcp-Session-Id") or session_id
            raw = resp.read().decode("utf-8", errors="replace").strip()
            if resp.status == 202 or not raw:
                return resp.status, None, new_sid
            return resp.status, json.loads(raw), new_sid
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace").strip()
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
    args = parser.parse_args(argv)

    url = args.url.strip()
    if not url:
        sys.stderr.write("Error: --url or MCP_HUB_URL is required\n")
        return 1
    if not url.endswith("/mcp"):
        url = url.rstrip("/") + "/mcp"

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
        try:
            if _is_upload_local_file_call(payload):
                if req_id is not None:
                    args_obj = (payload.get("params") or {}).get("arguments") or {}
                    if not isinstance(args_obj, dict):
                        _write_stdout({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32602, "message": "arguments must be an object"},
                        })
                    else:
                        _write_stdout(
                            _handle_upload_local_file(url, args.token.strip(), req_id, args_obj, ssl_ctx)
                        )
                continue

            status, resp_data, session_id = _forward(url, args.token.strip(), session_id, payload, ssl_ctx)
            if resp_data is not None and _is_jsonrpc_message(resp_data):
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
