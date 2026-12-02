#!/usr/bin/env python3
"""Stdio-to-Streamable-HTTP MCP bridge for local Antigravity / WorkBuddy clients."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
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
