#!/usr/bin/env python3
"""End-to-end test suite for Ops MCP Hub, agents, and stdio bridge."""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request


ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import hub  # noqa: E402


class OpsMcpHubE2ETest(unittest.TestCase):
    def setUp(self) -> None:
        self.admin_token = "test_admin_token_123456"
        self.state = hub.HubState(token=self.admin_token, offline_after=45, readonly=False)
        self.server = hub.OpsHubServer(("127.0.0.1", 0), self.state)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.spawned_procs: list[subprocess.Popen] = []
        self.temp_dirs: list[Path] = []

    def tearDown(self) -> None:
        for proc in self.spawned_procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        for d in self.temp_dirs:
            shutil.rmtree(d, ignore_errors=True)

    def _http(
        self,
        path: str,
        method: str = "GET",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: int = 10,
    ) -> tuple[int, dict[str, str], bytes]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers=headers or {},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def _mcp_call(
        self,
        payload: dict,
        session_id: str = "",
        token: str | None = None,
    ) -> tuple[int, dict[str, str], dict | None]:
        hdrs = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        tok = self.admin_token if token is None else token
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"
        if session_id:
            hdrs["Mcp-Session-Id"] = session_id

        status, resp_hdrs, raw = self._http(
            "/mcp",
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            timeout=35,
        )
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return status, resp_hdrs, parsed

    def _tool_call(self, name: str, arguments: dict, session_id: str = "") -> dict:
        status, _, data = self._mcp_call(
            {
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            session_id=session_id,
        )
        self.assertEqual(status, 200)
        self.assertIsNotNone(data)
        result = data["result"]
        text = result["content"][0]["text"]
        return {"isError": result.get("isError", False), "data": json.loads(text)}

    def _wait_for_target(self, target_name: str, timeout_s: float = 8.0) -> dict:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            res = self._tool_call("list_targets", {})
            for t in res["data"]["targets"]:
                if t["name"] == target_name and t["status"] == "online":
                    return t
            time.sleep(0.1)
        self.fail(f"Timed out waiting for target '{target_name}' to come online")

    def test_normalize_target_name(self) -> None:
        self.assertEqual(hub.normalize_target_name("order-api-7f8b9c6d4-xk2p9"), "order-api")
        self.assertEqual(hub.normalize_target_name("pay-svc-6d9c8b7f5a-9m2kz"), "pay-svc")
        self.assertEqual(hub.normalize_target_name("redis-0"), "redis-0")
        self.assertEqual(hub.normalize_target_name("web-01.prod"), "web-01.prod")
        self.assertEqual(hub.normalize_target_name("order-api-7f8b9c6d4-xk2p9", "custom_name"), "custom_name")

    def test_auth_and_static_script_lf_normalization(self) -> None:
        # Unauthorized MCP & SSE
        st_mcp, _, _ = self._mcp_call({"jsonrpc": "2.0", "id": 1, "method": "ping"}, token="")
        self.assertEqual(st_mcp, 401)
        st_sse, _, _ = self._http("/sse")
        self.assertEqual(st_sse, 401)

        # Bad join code rejected
        st_reg, _, reg_body = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": "000000", "hostname": "h1"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_reg, 403)
        self.assertFalse(json.loads(reg_body.decode("utf-8"))["ok"])

        # Static download endpoints have LF only and injected hub URL
        st_join, _, join_bytes = self._http("/join.sh", headers={"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(st_join, 200)
        self.assertNotIn(b"\r\n", join_bytes)
        self.assertIn(f"http://127.0.0.1:{self.port}".encode("utf-8"), join_bytes)

        st_join_ps, _, join_ps_bytes = self._http("/join.ps1", headers={"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(st_join_ps, 200)
        self.assertNotIn(b"\r\n", join_ps_bytes)
        self.assertIn(f"http://127.0.0.1:{self.port}".encode("utf-8"), join_ps_bytes)
        self.assertTrue(all(b <= 127 for b in join_ps_bytes), "join.ps1 must be pure ASCII for PS 5.1 compatibility")

        for fname in ("agent.py", "agent.mjs", "agent.sh", "agent.ps1"):
            st_dl, _, dl_bytes = self._http(f"/dl/{fname}")
            self.assertEqual(st_dl, 200)
            self.assertNotIn(b"\r\n", dl_bytes)
            if fname.endswith(".ps1"):
                self.assertTrue(all(b <= 127 for b in dl_bytes), f"{fname} must be pure ASCII for PS 5.1 compatibility")

    def test_streamable_http_and_python_agent_e2e(self) -> None:
        # Initialize & notifications/initialized & ping & tools/list
        st, hdrs, init_res = self._mcp_call({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test"}},
        })
        self.assertEqual(st, 200)
        sid = hdrs.get("Mcp-Session-Id", "")
        self.assertTrue(sid)
        self.assertEqual(init_res["result"]["serverInfo"]["name"], "ops-mcp-hub")

        st_notif, _, notif_body = self._mcp_call(
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            session_id=sid,
        )
        self.assertEqual(st_notif, 202)
        self.assertIsNone(notif_body)

        st_ping, _, ping_res = self._mcp_call({"jsonrpc": "2.0", "id": 2, "method": "ping"}, session_id=sid)
        self.assertEqual(st_ping, 200)
        self.assertEqual(ping_res["result"], {})

        st_tools, _, tools_res = self._mcp_call({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, session_id=sid)
        self.assertEqual(st_tools, 200)
        tool_names = {t["name"] for t in tools_res["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "create_join_command",
                "list_targets",
                "exec_cmd",
                "read_file",
                "patch_file",
                "upload_file",
                "upload_local_file",
                "download_remote_file",
                "push_staged_file",
                "rename_target",
                "disconnect_target",
                "list_join_codes",
                "revoke_join_code",
                "renew_join_code",
                "get_target_profile",
                "upsert_target_profile",
                "delete_target_profile",
                "check_hub_update",
            },
        )

        # Generate join code
        join_res = self._tool_call("create_join_command", {"name": "py-svc", "ttl_minutes": 5}, session_id=sid)
        self.assertFalse(join_res["isError"])
        code = join_res["data"]["code"]
        self.assertIn(code, join_res["data"]["commands"]["wget"])

        # Launch real python agent in an ops-agent-* temp dir
        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_py_"))
        self.temp_dirs.append(tmp_parent)
        workdir = tmp_parent / "ops-agent-9999"
        workdir.mkdir(parents=True)

        proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT_DIR / "agents" / "agent.py"),
                "--hub",
                self.base_url,
                "--code",
                code,
                "--idle",
                "5",
                "--workdir",
                str(workdir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(proc)

        target_info = self._wait_for_target("py-svc")
        self.assertTrue(target_info["runtime"].startswith("python-"))

        # Reusing single-use code must fail
        st_reuse, _, _ = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": code, "hostname": "dup"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_reuse, 403)

        # exec_cmd
        exec_res = self._tool_call("exec_cmd", {"target": "py-svc", "cmd": "echo hello_py_agent"}, session_id=sid)
        self.assertFalse(exec_res["isError"])
        self.assertIn("hello_py_agent", exec_res["data"]["stdout"])

        # Denylist check
        deny_res = self._tool_call("exec_cmd", {"target": "py-svc", "cmd": "rm -rf /"}, session_id=sid)
        self.assertTrue(deny_res["isError"])
        self.assertIn("refusing", deny_res["data"]["error"])

        # upload_file + read_file with grep & tail_lines
        log_path = str(tmp_parent / "app.log")
        upload_res = self._tool_call(
            "upload_file",
            {
                "target": "py-svc",
                "remote_path": log_path,
                "content": "INFO boot\nERROR db timeout\nINFO retry\nERROR redis lost\n",
            },
            session_id=sid,
        )
        self.assertFalse(upload_res["isError"])

        read_res = self._tool_call(
            "read_file",
            {"target": "py-svc", "path": log_path, "grep": "ERROR", "tail_lines": 1},
            session_id=sid,
        )
        self.assertFalse(read_res["isError"])
        self.assertEqual(read_res["data"]["returned_lines"], 1)
        self.assertIn("redis lost", read_res["data"]["content"])

        # disconnect_target stops agent and cleans workdir
        disc_res = self._tool_call("disconnect_target", {"target": "py-svc"}, session_id=sid)
        self.assertFalse(disc_res["isError"])
        proc.wait(timeout=8)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(workdir.exists(), "Agent should auto-clean ops-agent-* workdir on shutdown")

        # DELETE /mcp closes session
        st_del, _, _ = self._http(
            "/mcp",
            method="DELETE",
            headers={"Authorization": f"Bearer {self.admin_token}", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_del, 204)

    def test_node_agent_e2e(self) -> None:
        join_res = self._tool_call("create_join_command", {"name": "node-svc"})
        code = join_res["data"]["code"]

        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_node_"))
        self.temp_dirs.append(tmp_parent)
        workdir = tmp_parent / "ops-agent-node1"
        workdir.mkdir(parents=True)

        proc = subprocess.Popen(
            [
                "node",
                str(ROOT_DIR / "agents" / "agent.mjs"),
                "--hub",
                self.base_url,
                "--code",
                code,
                "--idle",
                "5",
                "--workdir",
                str(workdir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(proc)

        info = self._wait_for_target("node-svc")
        self.assertTrue(info["runtime"].startswith("node-"))

        exec_res = self._tool_call("exec_cmd", {"target": "node-svc", "cmd": "echo hello_node_agent"})
        self.assertFalse(exec_res["isError"])
        self.assertIn("hello_node_agent", exec_res["data"]["stdout"])

        target_file = str(tmp_parent / "sub" / "hello.txt")
        up_res = self._tool_call(
            "upload_file",
            {"target": "node-svc", "remote_path": target_file, "content": "line1\nline2\n"},
        )
        self.assertFalse(up_res["isError"])

        rd_res = self._tool_call("read_file", {"target": "node-svc", "path": target_file, "tail_lines": 1})
        self.assertFalse(rd_res["isError"])
        self.assertIn("line2", rd_res["data"]["content"])

        disc_res = self._tool_call("disconnect_target", {"target": "node-svc"})
        self.assertFalse(disc_res["isError"])
        proc.wait(timeout=8)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(workdir.exists())

    def test_line_protocol_and_pod_takeover_and_replica_suffix(self) -> None:
        # 1. Register first pod via line protocol -> auto strips K8s pod suffix to "order-api"
        c1 = self.state.create_join_code()["code"]
        reg1_body = (
            f"code={c1}\n"
            f"hostname=order-api-7f8b9c6d4-xk2p9\n"
            f"os=Linux\n"
            f"arch=x86_64\n"
            f"runtime=posix-sh\n"
            f"cwd_b64={base64.b64encode(b'/app').decode('ascii')}\n"
            f"user=app\n"
        ).encode("utf-8")
        st1, _, raw1 = self._http("/api/agent/register?proto=line", method="POST", body=reg1_body)
        self.assertEqual(st1, 200)
        kv1 = hub._parse_line_kv(raw1)
        self.assertEqual(kv1["STATUS"], "OK")
        self.assertEqual(kv1["TARGET_NAME"], "order-api")
        aid1 = kv1["AGENT_ID"]
        tok1 = kv1["AGENT_TOKEN"]

        # 2. Live replica with same pod prefix gets "order-api-2"
        c2 = self.state.create_join_code()["code"]
        st2, _, raw2 = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": c2, "hostname": "order-api-7f8b9c6d4-zz999"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st2, 200)
        self.assertEqual(json.loads(raw2.decode("utf-8"))["target_name"], "order-api-2")

        # 3. Line protocol poll & result round-trip
        result_box: dict = {}

        def _call_exec() -> None:
            result_box["res"] = self._tool_call("exec_cmd", {"target": aid1, "cmd": "uname -a"})

        t = threading.Thread(target=_call_exec, daemon=True)
        t.start()

        pst, _, praw = self._http(
            f"/api/agent/poll?id={aid1}&wait=5&proto=line",
            headers={"Authorization": f"Bearer {tok1}"},
        )
        self.assertEqual(pst, 200)
        pkv = hub._parse_line_kv(praw)
        self.assertEqual(pkv["ACTION"], "exec_cmd")
        tid = pkv["TASK_ID"]
        self.assertEqual(base64.b64decode(pkv["CMD_B64"]).decode("utf-8"), "uname -a")

        res_body = (
            f"OK=1\nEXIT_CODE=0\nTRUNCATED=0\n"
            f"STDOUT_B64={base64.b64encode(b'Linux container 5.15').decode('ascii')}\n"
            f"STDERR_B64=\nERROR_B64=\n"
        ).encode("utf-8")
        rst, _, _ = self._http(
            f"/api/agent/result?proto=line&id={aid1}&task_id={tid}",
            method="POST",
            body=res_body,
            headers={"Authorization": f"Bearer {tok1}"},
        )
        self.assertEqual(rst, 200)
        t.join(timeout=5)
        self.assertIn("Linux container 5.15", result_box["res"]["data"]["stdout"])

        # 4. Mark first agent offline, then new rebuilt pod takes over exact name "order-api"
        with self.state.lock:
            self.state.agents[aid1].disconnected = True

        c3 = self.state.create_join_code()["code"]
        st3, _, raw3 = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": c3, "hostname": "order-api-8a1b2c3d4-new11"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st3, 200)
        self.assertEqual(json.loads(raw3.decode("utf-8"))["target_name"], "order-api")

    def test_legacy_sse_and_stdio_bridge(self) -> None:
        # Legacy SSE flow
        req = urllib.request.Request(f"{self.base_url}/sse?token={self.admin_token}")
        with urllib.request.urlopen(req, timeout=10) as sse_resp:
            self.assertEqual(sse_resp.status, 200)
            ev1 = sse_resp.readline().decode("utf-8").strip()
            data1 = sse_resp.readline().decode("utf-8").strip()
            _ = sse_resp.readline()
            self.assertEqual(ev1, "event: endpoint")
            self.assertTrue(data1.startswith("data: /messages?session_id="))
            msg_path = data1[len("data: "):]

            post_st, _, _ = self._http(
                msg_path,
                method="POST",
                body=json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/list"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(post_st, 202)

            ev2 = sse_resp.readline().decode("utf-8").strip()
            data2 = sse_resp.readline().decode("utf-8").strip()
            self.assertEqual(ev2, "event: message")
            msg_json = json.loads(data2[len("data: "):])
            self.assertEqual(msg_json["id"], 11)
            self.assertEqual(len(msg_json["result"]["tools"]), 18)

        # Stdio bridge flow
        bridge_input = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_targets", "arguments": {}}}) + "\n"
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT_DIR / "mcp_stdio_bridge.py"),
                "--url",
                f"{self.base_url}/mcp",
                "--token",
                self.admin_token,
            ],
            input=bridge_input,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        out_lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(out_lines), 2)
        self.assertEqual(out_lines[0]["id"], 1)
        self.assertEqual(out_lines[1]["id"], 2)
        list_text = out_lines[1]["result"]["content"][0]["text"]
        self.assertTrue(list_text.startswith("[targets count=0 "), list_text)

    def test_join_code_lifecycle_and_admin_web_api(self) -> None:
        # Web UI HTML endpoints
        for ui_path in ("/", "/admin", "/admin/"):
            st, hdrs, body = self._http(ui_path)
            self.assertEqual(st, 200)
            self.assertIn("text/html", hdrs.get("Content-Type", ""))
            self.assertIn("Ops MCP Hub", body.decode("utf-8"))

        # Admin endpoints reject unauthorized calls
        for api_path in ("/api/admin/overview", "/api/admin/codes", "/api/admin/targets"):
            st_unauth, _, _ = self._http(api_path)
            self.assertEqual(st_unauth, 401)

        admin_hdrs = {
            "Authorization": f"Bearer {self.admin_token}",
            "Content-Type": "application/json",
        }

        # Create 3 codes: A (will be used), B (will be revoked), C (will expire)
        code_a = self._tool_call("create_join_command", {"name": "web-svc", "max_uses": 1})["data"]["code"]
        code_b = self._tool_call("create_join_command", {"name": "rev-svc"})["data"]["code"]
        code_c = self._tool_call("create_join_command", {"name": "exp-svc"})["data"]["code"]

        listed_init = self._tool_call("list_join_codes", {})["data"]
        self.assertEqual(listed_init["summary"]["active"], 3)
        by_code = {item["code"]: item for item in listed_init["codes"]}
        self.assertEqual(by_code[code_a]["status"], "active")
        self.assertEqual(by_code[code_a]["uses"], 0)
        self.assertIsNotNone(by_code[code_a]["commands"])

        # Register an agent using code A -> status becomes "used"
        st_reg_a, _, raw_reg_a = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": code_a, "hostname": "pod-a"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_reg_a, 200)
        aid_a = json.loads(raw_reg_a.decode("utf-8"))["agent_id"]

        # Reusing code A fails with 403
        st_reuse_a, _, _ = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": code_a, "hostname": "pod-a-dup"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_reuse_a, 403)

        # Revoke code B via MCP tool
        rev_res = self._tool_call("revoke_join_code", {"code": code_b})
        self.assertFalse(rev_res["isError"])
        self.assertEqual(rev_res["data"]["status"], "revoked")

        st_reg_b, _, raw_reg_b = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": code_b, "hostname": "pod-b"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_reg_b, 403)
        self.assertIn("revoked", json.loads(raw_reg_b.decode("utf-8"))["error"])

        # Backdate code C expiration
        with self.state.lock:
            self.state.join_codes[code_c]["expires_at"] = time.time() - 5

        st_reg_c, _, _ = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": code_c, "hostname": "pod-c"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_reg_c, 403)

        # Inspect list_join_codes summary & registered target link
        listed_after = self._tool_call("list_join_codes", {})["data"]
        self.assertEqual(listed_after["summary"]["active"], 0)
        self.assertEqual(listed_after["summary"]["used"], 1)
        self.assertEqual(listed_after["summary"]["revoked"], 1)
        self.assertEqual(listed_after["summary"]["expired"], 1)
        by_code_after = {item["code"]: item for item in listed_after["codes"]}
        self.assertEqual(by_code_after[code_a]["status"], "used")
        self.assertEqual(by_code_after[code_a]["uses"], 1)
        self.assertEqual(by_code_after[code_a]["registered_targets"][0]["name"], "web-svc")
        self.assertEqual(by_code_after[code_b]["status"], "revoked")
        self.assertEqual(by_code_after[code_c]["status"], "expired")

        # Filter via HTTP /api/admin/codes?status=used
        st_used, _, raw_used = self._http("/api/admin/codes?status=used", headers=admin_hdrs)
        self.assertEqual(st_used, 200)
        used_data = json.loads(raw_used.decode("utf-8"))
        self.assertEqual(used_data["count"], 1)
        self.assertEqual(used_data["codes"][0]["code"], code_a)

        # Overview & targets APIs
        st_ov, _, raw_ov = self._http("/api/admin/overview", headers=admin_hdrs)
        self.assertEqual(st_ov, 200)
        ov_data = json.loads(raw_ov.decode("utf-8"))
        self.assertEqual(ov_data["online_targets"], 1)
        self.assertEqual(ov_data["code_counts"]["used"], 1)

        st_tgt, _, raw_tgt = self._http("/api/admin/targets", headers=admin_hdrs)
        self.assertEqual(st_tgt, 200)
        tgt_data = json.loads(raw_tgt.decode("utf-8"))
        self.assertEqual(tgt_data["count"], 1)
        self.assertEqual(tgt_data["targets"][0]["agent_id"], aid_a)

        # /api/admin/exec denylist check returns 400
        st_deny, _, raw_deny = self._http(
            "/api/admin/exec",
            method="POST",
            body=json.dumps({"target": "web-svc", "cmd": "rm -rf /"}).encode("utf-8"),
            headers=admin_hdrs,
        )
        self.assertEqual(st_deny, 400)
        self.assertIn("refusing", json.loads(raw_deny.decode("utf-8"))["error"])

        # Purge inactive codes -> removes all 3
        st_purge_c, _, raw_purge_c = self._http("/api/admin/codes/purge", method="POST", body=b"{}", headers=admin_hdrs)
        self.assertEqual(st_purge_c, 200)
        self.assertEqual(json.loads(raw_purge_c.decode("utf-8"))["removed"], 3)

        # Mark target offline and purge offline targets
        with self.state.lock:
            self.state.agents[aid_a].disconnected = True
        st_purge_t, _, raw_purge_t = self._http("/api/admin/targets/purge", method="POST", body=b"{}", headers=admin_hdrs)
        self.assertEqual(st_purge_t, 200)
        self.assertEqual(json.loads(raw_purge_t.decode("utf-8"))["removed"], 1)

    def test_join_code_renewal(self) -> None:
        admin_hdrs = {
            "Authorization": f"Bearer {self.admin_token}",
            "Content-Type": "application/json",
        }

        # 1. Renew active code via MCP tool (default +30 min) and HTTP API (+30 min)
        created = self._tool_call("create_join_command", {"name": "renew-svc", "ttl_minutes": 10})["data"]
        code = created["code"]

        renew_mcp = self._tool_call("renew_join_code", {"code": code})
        self.assertFalse(renew_mcp["isError"])
        d1 = renew_mcp["data"]
        self.assertEqual(d1["extended_minutes"], 30)
        self.assertEqual(d1["renew_count"], 1)
        self.assertEqual(d1["ttl_minutes"], 40)
        self.assertGreaterEqual(d1["remaining_seconds"], 39 * 60)
        self.assertIn(code, d1["commands"]["wget"])

        st_http, _, raw_http = self._http(
            "/api/admin/codes/renew",
            method="POST",
            body=json.dumps({"code": code, "extend_minutes": 30}).encode("utf-8"),
            headers=admin_hdrs,
        )
        self.assertEqual(st_http, 200)
        d2 = json.loads(raw_http.decode("utf-8"))
        self.assertEqual(d2["renew_count"], 2)
        self.assertEqual(d2["ttl_minutes"], 70)
        self.assertGreaterEqual(d2["remaining_seconds"], 69 * 60)

        # 2. Expired unused code can be revived with +30 min renewal and used to register
        exp_code = self._tool_call("create_join_command", {"name": "revive-svc", "ttl_minutes": 1})["data"]["code"]
        with self.state.lock:
            self.state.join_codes[exp_code]["expires_at"] = time.time() - 60

        revived = self._tool_call("renew_join_code", {"code": exp_code, "extend_minutes": 30})
        self.assertFalse(revived["isError"])
        self.assertEqual(revived["data"]["previous_status"], "expired")
        self.assertEqual(revived["data"]["status"], "active")
        self.assertGreaterEqual(revived["data"]["remaining_seconds"], 29 * 60)

        st_reg, _, _ = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": exp_code, "hostname": "pod-revived"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_reg, 200)

        # 3. Used code cannot be renewed
        fail_used = self._tool_call("renew_join_code", {"code": exp_code})
        self.assertTrue(fail_used["isError"])
        self.assertIn("used", fail_used["data"]["error"])

        # 4. Revoked code cannot be renewed
        rev_code = self._tool_call("create_join_command", {"name": "rev-renew"})["data"]["code"]
        self._tool_call("revoke_join_code", {"code": rev_code})
        st_rev_renew, _, raw_rev_renew = self._http(
            "/api/admin/codes/renew",
            method="POST",
            body=json.dumps({"code": rev_code}).encode("utf-8"),
            headers=admin_hdrs,
        )
        self.assertEqual(st_rev_renew, 400)
        self.assertIn("revoked", json.loads(raw_rev_renew.decode("utf-8"))["error"])

    def test_github_release_check_and_one_click_update(self) -> None:
        # Build a valid .tar.gz release archive in memory
        tar_buf = io.BytesIO()
        updated_hub_py = (
            'SERVER_VERSION = "9.9.9"\n'
            'UPDATE_FILES = ["hub.py", "extra_module.py", "../escape.txt", ".env"]\n'
            'EXECUTABLE_FILES = {"hub.py", "deploy/new_helper.sh"}\n'
            "def ping():\n"
            '    return "ok"\n'
        ).encode("utf-8")
        updated_html = b"<html><body>Ops MCP Hub v9.9.9</body></html>"
        updated_join = b"#!/bin/sh\r\necho join v9.9.9\r\n"
        updated_join_ps1 = b"Write-Host 'join.ps1 v9.9.9'\n"
        updated_agent_ps1 = b"Write-Host 'agent.ps1 v9.9.9'\n"
        updated_future_agent = b"Write-Host 'future agent v9.9.9'\n"
        updated_extra_mod = b"EXTRA = 'v9.9.9'\n"
        updated_web_extra = b"console.log('v9.9.9');\n"
        updated_deploy_helper = b"#!/usr/bin/env bash\r\necho helper\r\n"

        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            for rel_path, content in [
                ("ops-mcp-hub-v9.9.9/hub.py", updated_hub_py),
                ("ops-mcp-hub-v9.9.9/extra_module.py", updated_extra_mod),
                ("ops-mcp-hub-v9.9.9/.env", b"SECRET=should_not_copy\n"),
                ("ops-mcp-hub-v9.9.9/web/index.html", updated_html),
                ("ops-mcp-hub-v9.9.9/web/extra.js", updated_web_extra),
                ("ops-mcp-hub-v9.9.9/agents/join.sh", updated_join),
                ("ops-mcp-hub-v9.9.9/agents/join.ps1", updated_join_ps1),
                ("ops-mcp-hub-v9.9.9/agents/agent.ps1", updated_agent_ps1),
                ("ops-mcp-hub-v9.9.9/agents/future_agent.ps1", updated_future_agent),
                ("ops-mcp-hub-v9.9.9/agents/.hidden", b"ignore\n"),
                ("ops-mcp-hub-v9.9.9/agents/__pycache__/agent.cpython-312.pyc", b"pyc"),
                ("ops-mcp-hub-v9.9.9/deploy/new_helper.sh", updated_deploy_helper),
            ]:
                ti = tarfile.TarInfo(name=rel_path)
                ti.size = len(content)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(content))
        tar_bytes = tar_buf.getvalue()

        class MockGitHubHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                host_hdr = self.headers.get("Host", "127.0.0.1")
                base_http = f"http://{host_hdr}"
                rel_obj = {
                    "tag_name": "v9.9.9",
                    "name": "v9.9.9",
                    "body": "Release notes for v9.9.9",
                    "html_url": "https://github.com/Jeanbin/mcp_hub/releases/tag/v9.9.9",
                    "published_at": "2026-12-01T12:00:00Z",
                    "prerelease": False,
                    "assets": [
                        {
                            "name": "ops-mcp-hub-v9.9.9.tar.gz",
                            "browser_download_url": f"{base_http}/download/ops-mcp-hub-v9.9.9.tar.gz",
                        }
                    ],
                }
                if self.path in (
                    "/repos/Jeanbin/mcp_hub/releases/latest",
                    "/repos/Jeanbin/mcp_hub/releases/tags/v9.9.9",
                ):
                    body = json.dumps(rel_obj).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/repos/Jeanbin/mcp_hub/releases?"):
                    body = json.dumps([rel_obj]).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/download/ops-mcp-hub-v9.9.9.tar.gz":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Content-Length", str(len(tar_bytes)))
                    self.end_headers()
                    self.wfile.write(tar_bytes)
                    return
                self.send_response(404)
                self.end_headers()

        mock_gh = HTTPServer(("127.0.0.1", 0), MockGitHubHandler)
        mock_port = mock_gh.server_address[1]
        mock_thread = threading.Thread(target=mock_gh.serve_forever, daemon=True)
        mock_thread.start()

        install_dir = Path(tempfile.mkdtemp(prefix="mcp_upd_target_"))
        self.temp_dirs.append(install_dir)
        (install_dir / "hub.py").write_text('SERVER_VERSION = "0.2.0"\n', encoding="utf-8")

        try:
            self.state.github_api_base = f"http://127.0.0.1:{mock_port}"
            self.state.install_dir = install_dir
            admin_hdrs = {
                "Authorization": f"Bearer {self.admin_token}",
                "Content-Type": "application/json",
            }

            # Check via HTTP API
            st_chk, _, raw_chk = self._http("/api/admin/update/check?include_releases=true", headers=admin_hdrs)
            self.assertEqual(st_chk, 200)
            chk_data = json.loads(raw_chk.decode("utf-8"))
            self.assertTrue(chk_data["ok"])
            self.assertTrue(chk_data["has_update"])
            self.assertEqual(chk_data["tag_name"], "v9.9.9")
            self.assertEqual(len(chk_data["releases"]), 1)

            # Check via MCP tool
            mcp_chk = self._tool_call("check_hub_update", {"include_releases": True})
            self.assertFalse(mcp_chk["isError"])
            self.assertTrue(mcp_chk["data"]["has_update"])

            # Apply update via HTTP API (without process restart)
            st_apply, _, raw_apply = self._http(
                "/api/admin/update/apply",
                method="POST",
                body=json.dumps({"restart": False}).encode("utf-8"),
                headers=admin_hdrs,
            )
            self.assertEqual(st_apply, 200)
            apply_data = json.loads(raw_apply.decode("utf-8"))
            self.assertTrue(apply_data["ok"])
            self.assertTrue(apply_data["updated"])
            self.assertEqual(apply_data["updated_version"], "9.9.9")
            self.assertIn("9.9.9", (install_dir / "hub.py").read_text(encoding="utf-8"))
            self.assertTrue((install_dir / ".update_backup" / "hub.py").is_file())
            self.assertNotIn(b"\r\n", (install_dir / "agents" / "join.sh").read_bytes())
            # Newly added files from release manifest and managed dirs must be discovered & installed
            self.assertEqual((install_dir / "extra_module.py").read_text(encoding="utf-8"), "EXTRA = 'v9.9.9'\n")
            self.assertIn("join.ps1 v9.9.9", (install_dir / "agents" / "join.ps1").read_text(encoding="utf-8"))
            self.assertIn("agent.ps1 v9.9.9", (install_dir / "agents" / "agent.ps1").read_text(encoding="utf-8"))
            self.assertIn("future agent v9.9.9", (install_dir / "agents" / "future_agent.ps1").read_text(encoding="utf-8"))
            self.assertIn("console.log('v9.9.9')", (install_dir / "web" / "extra.js").read_text(encoding="utf-8"))
            self.assertNotIn(b"\r\n", (install_dir / "deploy" / "new_helper.sh").read_bytes())
            # Dotfiles and __pycache__ artifacts must never be copied into install_dir
            self.assertFalse((install_dir / ".env").exists())
            self.assertFalse((install_dir / "agents" / ".hidden").exists())
            self.assertFalse((install_dir / "agents" / "__pycache__").exists())

            # Path traversal archive must be rejected
            bad_tar = Path(tempfile.mkdtemp(prefix="mcp_bad_tar_"))
            self.temp_dirs.append(bad_tar)
            bad_arc = bad_tar / "evil.tar.gz"
            with tarfile.open(bad_arc, "w:gz") as tf:
                ti = tarfile.TarInfo(name="../../evil.txt")
                ti.size = 4
                tf.addfile(ti, io.BytesIO(b"evil"))
            with self.assertRaises(ValueError):
                hub._safe_extract_archive(bad_arc, bad_tar / "out")
        finally:
            mock_gh.shutdown()
            mock_gh.server_close()
            mock_thread.join(timeout=3)

    def test_stdio_bridge_utf8_chinese_under_gbk_locale(self) -> None:
        env = dict(os.environ)
        env.pop("PYTHONUTF8", None)
        env.pop("PYTHONIOENCODING", None)

        msgs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "clientInfo": {"name": "中文客户端 🚀✓"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "create_join_command", "arguments": {"name": "order-svc"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "exec_cmd",
                    "arguments": {"target": "不存在的中文目标-测试✓", "cmd": "echo hi"},
                },
            },
        ]
        input_bytes = ("\n".join(json.dumps(m, ensure_ascii=False) for m in msgs) + "\n").encode("utf-8")

        proc = subprocess.run(
            [
                sys.executable,
                "-X",
                "utf8=0",
                str(ROOT_DIR / "mcp_stdio_bridge.py"),
                "--url",
                f"{self.base_url}/mcp",
                "--token",
                self.admin_token,
            ],
            input=input_bytes,
            capture_output=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", errors="replace"))
        self.assertNotIn(b"\r\n", proc.stdout)

        decoded = proc.stdout.decode("utf-8")
        out_lines = [json.loads(line) for line in decoded.strip().splitlines() if line.strip()]
        self.assertEqual(len(out_lines), 3)
        self.assertEqual(out_lines[0]["id"], 1)
        self.assertEqual(out_lines[1]["id"], 2)
        self.assertEqual(out_lines[2]["id"], 3)
        err_payload = json.loads(out_lines[2]["result"]["content"][0]["text"])
        self.assertIn("不存在的中文目标-测试✓", err_payload["error"])

        # Invalid Bearer token must still produce a valid JSON-RPC 2.0 error envelope
        bad_input = (
            json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
            + "\n"
        ).encode("utf-8")
        bad_proc = subprocess.run(
            [
                sys.executable,
                "-X",
                "utf8=0",
                str(ROOT_DIR / "mcp_stdio_bridge.py"),
                "--url",
                f"{self.base_url}/mcp",
                "--token",
                "wrong_token",
            ],
            input=bad_input,
            capture_output=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(bad_proc.returncode, 0)
        bad_resp = json.loads(bad_proc.stdout.decode("utf-8").strip())
        self.assertEqual(bad_resp["jsonrpc"], "2.0")
        self.assertEqual(bad_resp["id"], 99)
        self.assertIn("401", bad_resp["error"]["message"])

    @staticmethod
    def _find_posix_sh() -> str | None:
        candidates = []
        if os.name == "nt":
            candidates.extend([
                r"C:\Program Files (x86)\Git\usr\bin\sh.exe",
                r"C:\Program Files\Git\usr\bin\sh.exe",
                r"C:\Program Files (x86)\Git\bin\sh.exe",
                r"C:\Program Files\Git\bin\sh.exe",
            ])
        which_sh = shutil.which("sh")
        if which_sh:
            candidates.append(which_sh)
        for cand in candidates:
            if cand and Path(cand).is_file():
                return cand
        return None

    @staticmethod
    def _to_posix_path(path: Path | str) -> str:
        s = str(path)
        if os.name == "nt" and len(s) >= 2 and s[1] == ":":
            drive = s[0].lower()
            rest = s[2:].replace("\\", "/")
            return f"/{drive}{rest}"
        return s.replace("\\", "/")

    def test_agents_preserve_workdir_on_register_failure(self) -> None:
        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_fail_"))
        self.temp_dirs.append(tmp_parent)

        py_workdir = tmp_parent / "ops-agent-pyfail"
        py_workdir.mkdir(parents=True)
        py_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT_DIR / "agents" / "agent.py"),
                "--hub",
                self.base_url,
                "--code",
                "000000",
                "--workdir",
                str(py_workdir),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(py_proc.returncode, 0)
        self.assertIn("REGISTER_FAILED", py_proc.stderr)
        self.assertTrue(py_workdir.exists(), "agent.py should preserve workdir on register failure")

        node_workdir = tmp_parent / "ops-agent-nodefail"
        node_workdir.mkdir(parents=True)
        node_proc = subprocess.run(
            [
                "node",
                str(ROOT_DIR / "agents" / "agent.mjs"),
                "--hub",
                self.base_url,
                "--code",
                "000000",
                "--workdir",
                str(node_workdir),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(node_proc.returncode, 0)
        self.assertIn("REGISTER_FAILED", node_proc.stderr)
        self.assertTrue(node_workdir.exists(), "agent.mjs should preserve workdir on register failure")

    def test_posix_sh_agent_with_busybox_wget_post_data_only(self) -> None:
        sh_bin = self._find_posix_sh()
        self.assertIsNotNone(sh_bin, "POSIX sh is required for agent.sh regression test")

        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_bb_"))
        self.temp_dirs.append(tmp_parent)
        mock_bin = tmp_parent / "mock_bin"
        tool_bin = tmp_parent / "tool_bin"
        mock_bin.mkdir(parents=True)
        tool_bin.mkdir(parents=True)

        sh_dir = Path(sh_bin).resolve().parent
        usr_bin = sh_dir.parent / "usr" / "bin"
        needed_tools = [
            "awk", "base64", "basename", "cat", "chmod", "cut", "date", "dirname",
            "grep", "head", "hostname", "id", "mkdir", "mv", "rm", "sed", "sleep",
            "tail", "tr", "uname", "wc",
        ]
        for tool in needed_tools:
            candidates = [usr_bin / f"{tool}.exe", usr_bin / tool, sh_dir / f"{tool}.exe"]
            resolved = next((str(c) for c in candidates if c.is_file()), None) or shutil.which(tool)
            if resolved:
                wrapper = tool_bin / tool
                wrapper.write_bytes(f'#!/bin/sh\nexec "{self._to_posix_path(resolved)}" "$@"\n'.encode("utf-8"))
                os.chmod(wrapper, 0o755)

        mock_wget_py = tmp_parent / "mock_wget.py"
        mock_wget_py.write_text(
            """import sys
import urllib.error
import urllib.request

args = sys.argv[1:]
if "--help" in args:
    sys.stdout.write(
        "BusyBox v1.28.4 (2018-05-30 10:00:00 UTC) multi-call binary.\\n\\n"
        "Usage: wget [-cqS] [-O FILE] [-T SEC] [--header STR] [--post-data STR] URL\\n\\n"
        "Options:\\n"
        "\\t-S\\t\\tPrint server response\\n"
        "\\t-T SEC\\t\\tNetwork read timeout is SEC seconds\\n"
        "\\t--header STR\\tAdd header\\n"
        "\\t--post-data STR\\tUse POST method with STR data\\n"
    )
    sys.exit(0)

show_headers = False
out_path = "-"
post_data = None
headers = {}
url = ""
i = 0
while i < len(args):
    a = args[i]
    if a == "-q":
        i += 1
    elif a == "-S":
        show_headers = True
        i += 1
    elif a == "-T" and i + 1 < len(args):
        i += 2
    elif a == "--no-check-certificate":
        i += 1
    elif a == "-O" and i + 1 < len(args):
        out_path = args[i + 1]
        i += 2
    elif a.startswith("--header="):
        hdr = a[len("--header="):]
        if ":" in hdr:
            k, v = hdr.split(":", 1)
            headers[k.strip()] = v.strip()
        i += 1
    elif a.startswith("--post-data="):
        post_data = a[len("--post-data="):]
        i += 1
    elif a.startswith("--post-file="):
        sys.stderr.write("wget: unrecognized option: post-file\\n")
        sys.exit(1)
    elif a.startswith("-"):
        i += 1
    else:
        url = a
        i += 1

data = post_data.encode("utf-8") if post_data is not None else None
req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
try:
    with urllib.request.urlopen(req, timeout=35) as resp:
        if show_headers:
            sys.stderr.write(f"  HTTP/1.1 {resp.status} {resp.reason}\\n")
        body = resp.read()
        if resp.status == 204:
            sys.stderr.write("wget: server returned error: HTTP/1.1 204 No Content\\n")
            sys.exit(1)
        if out_path == "-":
            sys.stdout.buffer.write(body)
        else:
            with open(out_path, "wb") as fh:
                fh.write(body)
except urllib.error.HTTPError as exc:
    if show_headers:
        sys.stderr.write(f"  HTTP/1.1 {exc.code} {exc.reason}\\n")
    body = exc.read()
    if out_path != "-":
        with open(out_path, "wb") as fh:
            fh.write(body)
    sys.stderr.write(f"wget: server returned error: HTTP/1.1 {exc.code} {exc.reason}\\n")
    sys.exit(1)
""",
            encoding="utf-8",
        )
        wget_wrapper = mock_bin / "wget"
        wget_wrapper.write_bytes(
            f'#!/bin/sh\nexec "{self._to_posix_path(sys.executable)}" "{self._to_posix_path(mock_wget_py)}" "$@"\n'.encode("utf-8")
        )
        os.chmod(wget_wrapper, 0o755)

        posix_path_env = f"{self._to_posix_path(mock_bin)}:{self._to_posix_path(tool_bin)}"

        # 1. Invalid code must fail, preserve workdir, and report real status + http_tool
        fail_workdir = tmp_parent / "ops-agent-bbfail"
        fail_workdir.mkdir(parents=True)
        fail_proc = subprocess.run(
            [
                sh_bin,
                "-c",
                'export PATH="$1"; shift; exec "$@"',
                "sh",
                posix_path_env,
                sh_bin,
                self._to_posix_path(ROOT_DIR / "agents" / "agent.sh"),
                "--hub",
                self.base_url,
                "--code",
                "000000",
                "--workdir",
                self._to_posix_path(fail_workdir),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("REGISTER_FAILED", fail_proc.stderr)
        self.assertIn("status=403", fail_proc.stderr)
        self.assertIn("http_tool=wget", fail_proc.stderr)
        self.assertTrue(fail_workdir.exists(), "agent.sh should preserve workdir on register failure")

        # 2. Valid code must register, survive 204 poll, execute tools, and clean workdir on disconnect
        code = self._tool_call("create_join_command", {"name": "bb-svc"})["data"]["code"]
        ok_workdir = tmp_parent / "ops-agent-bbok"
        ok_workdir.mkdir(parents=True)
        proc = subprocess.Popen(
            [
                sh_bin,
                "-c",
                'export PATH="$1"; shift; exec "$@"',
                "sh",
                posix_path_env,
                sh_bin,
                self._to_posix_path(ROOT_DIR / "agents" / "agent.sh"),
                "--hub",
                self.base_url,
                "--code",
                code,
                "--idle",
                "5",
                "--workdir",
                self._to_posix_path(ok_workdir),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(proc)

        info = self._wait_for_target("bb-svc")
        self.assertEqual(info["runtime"], "posix-sh")

        exec_res = self._tool_call("exec_cmd", {"target": "bb-svc", "cmd": "echo hello_busybox_sh"})
        self.assertFalse(exec_res["isError"])
        self.assertIn("hello_busybox_sh", exec_res["data"]["stdout"])

        target_file = self._to_posix_path(tmp_parent / "bb_sub" / "test.txt")
        up_res = self._tool_call(
            "upload_file",
            {"target": "bb-svc", "remote_path": target_file, "content": "alpha\nbeta\n"},
        )
        self.assertFalse(up_res["isError"])

        rd_res = self._tool_call("read_file", {"target": "bb-svc", "path": target_file, "tail_lines": 1})
        self.assertFalse(rd_res["isError"])
        rd_text = rd_res["data"].get("content") or rd_res["data"].get("stdout", "")
        self.assertIn("beta", rd_text)

        disc_res = self._tool_call("disconnect_target", {"target": "bb-svc"})
        self.assertFalse(disc_res["isError"])
        proc.wait(timeout=8)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(ok_workdir.exists(), "agent.sh should clean workdir after successful session shutdown")

    def test_join_sh_surfaces_register_failure_log(self) -> None:
        sh_bin = self._find_posix_sh()
        self.assertIsNotNone(sh_bin, "POSIX sh is required for join.sh regression test")

        st, _, join_bytes = self._http("/join.sh", headers={"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(st, 200)

        env = dict(os.environ)
        sh_dir = str(Path(sh_bin).resolve().parent)
        env["PATH"] = f"{sh_dir}{os.pathsep}{env.get('PATH', '')}"

        proc = subprocess.run(
            [sh_bin, "-s", "--", "--code", "000000"],
            input=join_bytes.decode("utf-8"),
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Failed to register with Hub", proc.stderr)
        self.assertIn("runtime=", proc.stderr)
        self.assertIn("REGISTER_FAILED", proc.stderr)

    def _build_posix_tool_bin(self, sh_bin: str, dest_dir: Path, extra_tools: tuple[str, ...] = ()) -> None:
        sh_dir = Path(sh_bin).resolve().parent
        usr_bin = sh_dir.parent / "usr" / "bin"
        needed_tools = (
            "awk", "base64", "basename", "cat", "chmod", "cut", "date", "dirname",
            "grep", "head", "hostname", "id", "mkdir", "mv", "rm", "sed", "sleep",
            "tail", "tr", "uname", "wc",
        ) + extra_tools
        for tool in needed_tools:
            candidates = [usr_bin / f"{tool}.exe", usr_bin / tool, sh_dir / f"{tool}.exe", sh_dir / tool]
            resolved = next((str(c) for c in candidates if c.is_file()), None) or shutil.which(tool)
            if resolved:
                wrapper = dest_dir / tool
                wrapper.write_bytes(f'#!/bin/sh\nexec "{self._to_posix_path(resolved)}" "$@"\n'.encode("utf-8"))
                os.chmod(wrapper, 0o755)

    @staticmethod
    def _write_minimal_wget_no_post(mock_bin: Path) -> None:
        wget_stub = mock_bin / "wget"
        wget_stub.write_bytes(
            b'#!/bin/sh\nif [ "$1" = "--help" ]; then\n'
            b'  echo "BusyBox v1.24.2 multi-call binary."\n'
            b'  echo "Usage: wget [-cq] [-O FILE] URL"\n'
            b'  exit 0\n'
            b'fi\nexit 1\n'
        )
        os.chmod(wget_stub, 0o755)

    def test_posix_sh_agent_with_bash_tcp_fallback(self) -> None:
        sh_bin = self._find_posix_sh()
        self.assertIsNotNone(sh_bin, "POSIX sh is required for bash-tcp regression test")

        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_bashtcp_"))
        self.temp_dirs.append(tmp_parent)
        mock_bin = tmp_parent / "mock_bin"
        tool_bin = tmp_parent / "tool_bin"
        mock_bin.mkdir(parents=True)
        tool_bin.mkdir(parents=True)

        self._build_posix_tool_bin(sh_bin, tool_bin, extra_tools=("bash",))
        self._write_minimal_wget_no_post(mock_bin)
        # Put a failing nc in mock_bin to prove bash-tcp takes precedence over nc
        bad_nc = mock_bin / "nc"
        bad_nc.write_bytes(b"#!/bin/sh\nexit 99\n")
        os.chmod(bad_nc, 0o755)

        posix_path_env = f"{self._to_posix_path(mock_bin)}:{self._to_posix_path(tool_bin)}"

        fail_workdir = tmp_parent / "ops-agent-btfail"
        fail_workdir.mkdir(parents=True)
        fail_proc = subprocess.run(
            [
                sh_bin,
                "-c",
                'export PATH="$1"; shift; exec "$@"',
                "sh",
                posix_path_env,
                sh_bin,
                self._to_posix_path(ROOT_DIR / "agents" / "agent.sh"),
                "--hub",
                self.base_url,
                "--code",
                "000000",
                "--workdir",
                self._to_posix_path(fail_workdir),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("REGISTER_FAILED", fail_proc.stderr)
        self.assertIn("status=403", fail_proc.stderr)
        self.assertIn("http_tool=bash-tcp", fail_proc.stderr)
        self.assertTrue(fail_workdir.exists())

        code = self._tool_call("create_join_command", {"name": "bt-svc"})["data"]["code"]
        ok_workdir = tmp_parent / "ops-agent-btok"
        ok_workdir.mkdir(parents=True)
        proc = subprocess.Popen(
            [
                sh_bin,
                "-c",
                'export PATH="$1"; shift; exec "$@"',
                "sh",
                posix_path_env,
                sh_bin,
                self._to_posix_path(ROOT_DIR / "agents" / "agent.sh"),
                "--hub",
                self.base_url,
                "--code",
                code,
                "--idle",
                "5",
                "--workdir",
                self._to_posix_path(ok_workdir),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(proc)

        info = self._wait_for_target("bt-svc")
        self.assertEqual(info["runtime"], "posix-sh")

        exec_res = self._tool_call("exec_cmd", {"target": "bt-svc", "cmd": "echo hello_bash_tcp"})
        self.assertFalse(exec_res["isError"])
        self.assertIn("hello_bash_tcp", exec_res["data"]["stdout"])

        target_file = self._to_posix_path(tmp_parent / "bt_sub" / "test.txt")
        up_res = self._tool_call(
            "upload_file",
            {"target": "bt-svc", "remote_path": target_file, "content": "one\ntwo\n"},
        )
        self.assertFalse(up_res["isError"])

        rd_res = self._tool_call("read_file", {"target": "bt-svc", "path": target_file, "tail_lines": 1})
        self.assertFalse(rd_res["isError"])
        rd_text = rd_res["data"].get("content") or rd_res["data"].get("stdout", "")
        self.assertIn("two", rd_text)

        disc_res = self._tool_call("disconnect_target", {"target": "bt-svc"})
        self.assertFalse(disc_res["isError"])
        proc.wait(timeout=8)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(ok_workdir.exists())

    def test_posix_sh_agent_with_busybox_nc_eof_fallback(self) -> None:
        sh_bin = self._find_posix_sh()
        self.assertIsNotNone(sh_bin, "POSIX sh is required for nc regression test")

        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_nc_"))
        self.temp_dirs.append(tmp_parent)
        mock_bin = tmp_parent / "mock_bin"
        tool_bin = tmp_parent / "tool_bin"
        mock_bin.mkdir(parents=True)
        tool_bin.mkdir(parents=True)

        self._build_posix_tool_bin(sh_bin, tool_bin)
        self._write_minimal_wget_no_post(mock_bin)

        mock_nc_py = tmp_parent / "mock_nc.py"
        mock_nc_py.write_text(
            """import os
import socket
import sys
import threading

args = sys.argv[1:]
if "--help" in args:
    sys.stdout.write("BusyBox v1.28.4 multi-call binary.\\nUsage: nc [-w SEC] IPADDR PORT\\n")
    sys.exit(0)

timeout_s = 15
positional = []
i = 0
while i < len(args):
    if args[i] == "-w" and i + 1 < len(args):
        timeout_s = int(args[i + 1])
        i += 2
    elif args[i].startswith("-"):
        i += 1
    else:
        positional.append(args[i])
        i += 1

host, port = positional[0], int(positional[1])

# Read exactly one HTTP/1.0 request from fd 0 without waiting for stdin EOF
req_buf = bytearray()
while b"\\r\\n\\r\\n" not in req_buf:
    b = os.read(0, 1)
    if not b:
        break
    req_buf.extend(b)

hdr_end = req_buf.find(b"\\r\\n\\r\\n")
content_len = 0
if hdr_end != -1:
    for line in req_buf[:hdr_end].decode("latin1").splitlines():
        if line.lower().startswith("content-length:"):
            content_len = int(line.split(":", 1)[1].strip())
while content_len > 0:
    chunk = os.read(0, content_len)
    if not chunk:
        break
    req_buf.extend(chunk)
    content_len -= len(chunk)

stdin_eof = threading.Event()
def _watch_eof():
    while True:
        c = os.read(0, 64)
        if not c:
            stdin_eof.set()
            break

threading.Thread(target=_watch_eof, daemon=True).start()

with socket.create_connection((host, port), timeout=timeout_s) as sock:
    sock.settimeout(timeout_s)
    sock.sendall(bytes(req_buf))
    first = True
    while True:
        chunk = sock.recv(4096)
        if first:
            # Mimic BusyBox nc: if stdin already hit EOF before response arrives, exit empty
            if stdin_eof.is_set():
                sys.exit(0)
            first = False
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
""",
            encoding="utf-8",
        )
        nc_wrapper = mock_bin / "nc"
        nc_wrapper.write_bytes(
            f'#!/bin/sh\nexec "{self._to_posix_path(sys.executable)}" "{self._to_posix_path(mock_nc_py)}" "$@"\n'.encode("utf-8")
        )
        os.chmod(nc_wrapper, 0o755)

        posix_path_env = f"{self._to_posix_path(mock_bin)}:{self._to_posix_path(tool_bin)}"

        fail_workdir = tmp_parent / "ops-agent-ncfail"
        fail_workdir.mkdir(parents=True)
        fail_proc = subprocess.run(
            [
                sh_bin,
                "-c",
                'export PATH="$1"; shift; exec "$@"',
                "sh",
                posix_path_env,
                sh_bin,
                self._to_posix_path(ROOT_DIR / "agents" / "agent.sh"),
                "--hub",
                self.base_url,
                "--code",
                "000000",
                "--workdir",
                self._to_posix_path(fail_workdir),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("REGISTER_FAILED", fail_proc.stderr)
        self.assertIn("status=403", fail_proc.stderr)
        self.assertIn("http_tool=nc", fail_proc.stderr)

        code = self._tool_call("create_join_command", {"name": "nc-svc"})["data"]["code"]
        ok_workdir = tmp_parent / "ops-agent-ncok"
        ok_workdir.mkdir(parents=True)
        proc = subprocess.Popen(
            [
                sh_bin,
                "-c",
                'export PATH="$1"; shift; exec "$@"',
                "sh",
                posix_path_env,
                sh_bin,
                self._to_posix_path(ROOT_DIR / "agents" / "agent.sh"),
                "--hub",
                self.base_url,
                "--code",
                code,
                "--idle",
                "5",
                "--workdir",
                self._to_posix_path(ok_workdir),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(proc)

        info = self._wait_for_target("nc-svc")
        self.assertEqual(info["runtime"], "posix-sh")

        exec_res = self._tool_call("exec_cmd", {"target": "nc-svc", "cmd": "echo hello_busybox_nc"})
        self.assertFalse(exec_res["isError"])
        self.assertIn("hello_busybox_nc", exec_res["data"]["stdout"])

        disc_res = self._tool_call("disconnect_target", {"target": "nc-svc"})
        self.assertFalse(disc_res["isError"])
        proc.wait(timeout=8)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(ok_workdir.exists())

    def test_readonly_default_mode_and_runtime_switch(self) -> None:
        # 1. Defaults: HubState and parse_args default to readonly=True; --readwrite overrides
        default_state = hub.HubState(token="tok")
        self.assertTrue(default_state.readonly)
        self.assertEqual(default_state.get_mode_status()["mode"], "readonly")
        args_default = hub.parse_args([])
        self.assertFalse(args_default.readwrite)
        args_rw = hub.parse_args(["--readwrite"])
        self.assertTrue(args_rw.readwrite)

        # MCP tools remain exactly 17 and never expose mode switching to AI
        tool_names = {t["name"] for t in hub.MCP_TOOLS}
        self.assertEqual(len(hub.MCP_TOOLS), 18)
        self.assertFalse(any("mode" in n or "readonly" in n for n in tool_names))

        # 2. validate_readonly_command allow/deny matrix
        allowed_cmds = [
            "echo hi",
            "uname -a && id",
            "ps aux | head -n 20",
            "cat /sys/fs/cgroup/memory.current 2>/dev/null || echo fallback",
            "env | sort",
            "awk '$3 > 10 {print $1}'",
            "sed -n '1,20p' /etc/hosts",
            "find /app -maxdepth 2 -name '*.jar'",
            "jcmd 1 GC.heap_info",
            "curl -sS -m 5 http://127.0.0.1/health",
            "ss -tlnp 2>&1 | head -n 10",
        ]
        for cmd in allowed_cmds:
            self.assertIsNone(hub.validate_readonly_command(cmd), msg=f"Expected readonly allow for: {cmd}")

        blocked_cmds = [
            "rm /tmp/x",
            "touch /tmp/x",
            "echo a > /tmp/x",
            "echo a >> /tmp/x",
            "sed -i 's/a/b/' /tmp/x",
            "python3 -c 'print(1)'",
            "sh -c 'ls'",
            "echo $(id)",
            "echo `id`",
            "find /tmp -delete",
            "find /tmp -exec rm {} \\;",
            "awk '{system(\"id\")}'",
            "awk '{print \"x\" > \"/tmp/a\"}'",
            "env rm /tmp/x",
            "sort -o /tmp/a /tmp/b",
            "curl -X POST http://127.0.0.1/",
            "curl -so /tmp/a http://127.0.0.1/",
            "curl -d 'a=1' http://127.0.0.1/",
            "jcmd 1 GC.heap_dump /tmp/a.hprof",
            "wget http://127.0.0.1/x",
        ]
        for cmd in blocked_cmds:
            self.assertIsNotNone(hub.validate_readonly_command(cmd), msg=f"Expected readonly block for: {cmd}")

        # 3. End-to-end readonly Hub + Python agent + runtime mode switch
        ro_token = "ro_admin_token_999"
        ro_state = hub.HubState(token=ro_token, offline_after=45)
        self.assertTrue(ro_state.readonly)
        ro_server = hub.OpsHubServer(("127.0.0.1", 0), ro_state)
        ro_port = ro_server.server_address[1]
        ro_base = f"http://127.0.0.1:{ro_port}"
        ro_thread = threading.Thread(target=ro_server.serve_forever, daemon=True)
        ro_thread.start()

        def _ro_http(path: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None) -> tuple[int, dict]:
            req = urllib.request.Request(f"{ro_base}{path}", data=body, headers=headers or {}, method=method)
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    raw = resp.read().decode("utf-8")
                    return resp.status, json.loads(raw) if raw else {}
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8")
                return exc.code, json.loads(raw) if raw else {}

        def _ro_tool(name: str, arguments: dict) -> dict:
            st, resp = _ro_http(
                "/mcp",
                method="POST",
                body=json.dumps({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                }).encode("utf-8"),
                headers={"Authorization": f"Bearer {ro_token}", "Content-Type": "application/json"},
            )
            self.assertEqual(st, 200)
            res = resp["result"]
            return {"isError": res.get("isError", False), "data": json.loads(res["content"][0]["text"])}

        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_ro_"))
        self.temp_dirs.append(tmp_parent)
        workdir = tmp_parent / "ops-agent-ro"
        workdir.mkdir(parents=True)
        proc = None

        try:
            code = _ro_tool("create_join_command", {"name": "ro-svc"})["data"]["code"]
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(ROOT_DIR / "agents" / "agent.py"),
                    "--hub",
                    ro_base,
                    "--code",
                    code,
                    "--idle",
                    "5",
                    "--workdir",
                    str(workdir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.spawned_procs.append(proc)

            deadline = time.time() + 8.0
            while time.time() < deadline:
                tgts = _ro_tool("list_targets", {})["data"]["targets"]
                if any(t["name"] == "ro-svc" and t["status"] == "online" for t in tgts):
                    break
                time.sleep(0.1)

            ro_file = str(tmp_parent / "ro_write.txt")

            # Readonly blocks upload_file and mutating exec_cmd, allows echo
            up_blocked = _ro_tool("upload_file", {"target": "ro-svc", "remote_path": ro_file, "content": "x"})
            self.assertTrue(up_blocked["isError"])
            self.assertTrue(up_blocked["data"].get("readonly_blocked"))

            exec_blocked = _ro_tool("exec_cmd", {"target": "ro-svc", "cmd": f"touch {ro_file}"})
            self.assertTrue(exec_blocked["isError"])
            self.assertTrue(exec_blocked["data"].get("readonly_blocked"))

            exec_ok = _ro_tool("exec_cmd", {"target": "ro-svc", "cmd": "echo ro_ok"})
            self.assertFalse(exec_ok["isError"])
            self.assertIn("ro_ok", exec_ok["data"]["stdout"])

            # /api/admin/mode requires auth
            st_unauth, _ = _ro_http(
                "/api/admin/mode",
                method="POST",
                body=json.dumps({"readonly": False, "duration_minutes": 15}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_unauth, 401)

            admin_hdrs = {"Authorization": f"Bearer {ro_token}", "Content-Type": "application/json"}
            st_rw, rw_res = _ro_http(
                "/api/admin/mode",
                method="POST",
                body=json.dumps({"readonly": False, "duration_minutes": 15}).encode("utf-8"),
                headers=admin_hdrs,
            )
            self.assertEqual(st_rw, 200)
            self.assertFalse(rw_res["readonly"])
            self.assertGreater(rw_res["readwrite_remaining_seconds"], 0)

            st_ov, ov_res = _ro_http("/api/admin/overview", headers=admin_hdrs)
            self.assertEqual(st_ov, 200)
            self.assertFalse(ov_res["readonly"])
            self.assertGreater(ov_res["readwrite_remaining_seconds"], 0)

            up_ok = _ro_tool("upload_file", {"target": "ro-svc", "remote_path": ro_file, "content": "allowed\n"})
            self.assertFalse(up_ok["isError"])

            # Auto-revert when readwrite_expires_at elapses
            with ro_state.lock:
                ro_state.readwrite_expires_at = time.time() - 1
            up_reverted = _ro_tool("upload_file", {"target": "ro-svc", "remote_path": ro_file, "content": "denied\n"})
            self.assertTrue(up_reverted["isError"])
            self.assertTrue(up_reverted["data"].get("readonly_blocked"))

            # Switch to readwrite and manually switch back to readonly
            _ro_http(
                "/api/admin/mode",
                method="POST",
                body=json.dumps({"readonly": False, "duration_minutes": 15}).encode("utf-8"),
                headers=admin_hdrs,
            )
            st_back, back_res = _ro_http(
                "/api/admin/mode",
                method="POST",
                body=json.dumps({"readonly": True}).encode("utf-8"),
                headers=admin_hdrs,
            )
            self.assertEqual(st_back, 200)
            self.assertTrue(back_res["readonly"])
            self.assertEqual(back_res["readwrite_remaining_seconds"], 0)

            _ro_tool("disconnect_target", {"target": "ro-svc"})
            if proc is not None:
                proc.wait(timeout=8)
        finally:
            ro_server.shutdown()
            ro_server.server_close()
            ro_thread.join(timeout=3)

    def test_target_idle_remaining_seconds(self) -> None:
        code = self.state.create_join_code(idle_minutes=30)["code"]
        st_reg, _, raw_reg = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": code, "hostname": "idle-pod", "idle_minutes": 30}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_reg, 200)
        reg_data = json.loads(raw_reg.decode("utf-8"))
        aid = reg_data["agent_id"]
        tok = reg_data["agent_token"]

        admin_hdrs = {"Authorization": f"Bearer {self.admin_token}"}
        tgt1 = self._tool_call("list_targets", {})["data"]["targets"][0]
        self.assertGreater(tgt1["idle_remaining_seconds"], 1750)
        self.assertLessEqual(tgt1["idle_remaining_seconds"], 1800)
        self.assertIsNotNone(tgt1["idle_expires_at"])

        st_api, _, raw_api = self._http("/api/admin/targets", headers=admin_hdrs)
        self.assertEqual(st_api, 200)
        api_tgt = json.loads(raw_api.decode("utf-8"))["targets"][0]
        self.assertGreater(api_tgt["idle_remaining_seconds"], 1750)

        with self.state.lock:
            self.state.agents[aid].last_task_at -= 120
        tgt2 = self._tool_call("list_targets", {})["data"]["targets"][0]
        self.assertLessEqual(tgt2["idle_remaining_seconds"], 1685)
        self.assertGreater(tgt2["idle_remaining_seconds"], 1650)

        # Dispatching a task refreshes last_task_at and resets idle countdown
        result_box: dict = {}

        def _run_cmd() -> None:
            result_box["res"] = self._tool_call("exec_cmd", {"target": aid, "cmd": "echo ping"})

        t = threading.Thread(target=_run_cmd, daemon=True)
        t.start()
        pst, _, praw = self._http(
            f"/api/agent/poll?id={aid}&wait=5&proto=json",
            headers={"Authorization": f"Bearer {tok}"},
        )
        self.assertEqual(pst, 200)
        tid = json.loads(praw.decode("utf-8"))["task"]["task_id"]
        self._http(
            "/api/agent/result?proto=json",
            method="POST",
            body=json.dumps({
                "agent_id": aid,
                "task_id": tid,
                "result": {"ok": True, "exit_code": 0, "stdout": "ping\n", "stderr": ""},
            }).encode("utf-8"),
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        )
        t.join(timeout=5)

        tgt3 = self._tool_call("list_targets", {})["data"]["targets"][0]
        self.assertGreater(tgt3["idle_remaining_seconds"], 1790)

        # Offline target reports idle_remaining_seconds == 0
        with self.state.lock:
            self.state.agents[aid].disconnected = True
        tgt_off = self._tool_call("list_targets", {"include_offline": True})["data"]["targets"][0]
        self.assertEqual(tgt_off["status"], "offline")
        self.assertEqual(tgt_off["idle_remaining_seconds"], 0)
        self.assertIsNone(tgt_off["idle_expires_at"])

    def _generate_self_signed_pem(self, out_dir: Path, cn: str = "127.0.0.1") -> tuple[Path, Path] | None:
        cert_path = out_dir / f"{cn}.pem"
        key_path = out_dir / f"{cn}.key"
        openssl_bin = shutil.which("openssl")
        if not openssl_bin and os.name == "nt":
            git_openssl = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
            if git_openssl.is_file():
                openssl_bin = str(git_openssl)
        if openssl_bin:
            proc = subprocess.run(
                [
                    openssl_bin,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    f"/CN={cn}",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and cert_path.is_file() and key_path.is_file():
                return cert_path, key_path
        return None

    def test_build_ssl_context_validation_and_args(self) -> None:
        self.assertIsNone(hub.build_ssl_context("", "", ""))
        with self.assertRaises(ValueError):
            hub.build_ssl_context("", "/tmp/missing.key", "")
        with self.assertRaises(ValueError):
            hub.build_ssl_context("", "", "/tmp/missing-ca.pem")
        with self.assertRaises(FileNotFoundError):
            hub.build_ssl_context("/nonexistent/cert.pem", "/nonexistent/key.pem")

        parsed = hub.parse_args([
            "--port", "2096",
            "--tls-cert", "/etc/ops-mcp-hub/origin.pem",
            "--tls-key", "/etc/ops-mcp-hub/origin.key",
            "--tls-client-ca", "/etc/ops-mcp-hub/ca.pem",
        ])
        self.assertEqual(parsed.port, 2096)
        self.assertEqual(parsed.tls_cert, "/etc/ops-mcp-hub/origin.pem")
        self.assertEqual(parsed.tls_key, "/etc/ops-mcp-hub/origin.key")
        self.assertEqual(parsed.tls_client_ca, "/etc/ops-mcp-hub/ca.pem")

    def test_native_tls_server_https_and_agent_e2e(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-tls-test-"))
        self.temp_dirs.append(tmp_dir)
        pair = self._generate_self_signed_pem(tmp_dir, "127.0.0.1")
        if pair is None:
            self.skipTest("openssl binary unavailable to generate test certificate")
        cert_path, key_path = pair

        # Also test combined cert+key PEM without separate key argument
        combined_path = tmp_dir / "combined.pem"
        combined_path.write_text(
            cert_path.read_text(encoding="utf-8") + "\n" + key_path.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        combined_ctx = hub.build_ssl_context(str(combined_path))
        self.assertIsNotNone(combined_ctx)

        ssl_ctx = hub.build_ssl_context(str(cert_path), str(key_path))
        self.assertIsNotNone(ssl_ctx)

        tls_state = hub.HubState(token=self.admin_token, offline_after=45, readonly=False)
        tls_server = hub.OpsHubServer(("127.0.0.1", 0), tls_state, ssl_context=ssl_ctx)
        tls_port = tls_server.server_address[1]
        tls_base = f"https://127.0.0.1:{tls_port}"
        tls_thread = threading.Thread(target=tls_server.serve_forever, daemon=True)
        tls_thread.start()

        client_ctx = ssl.create_default_context()
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE

        def _https(path: str, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None):
            req = urllib.request.Request(
                f"{tls_base}{path}",
                data=body,
                headers=headers or {},
                method=method,
            )
            try:
                with urllib.request.urlopen(req, timeout=15, context=client_ctx) as resp:
                    return resp.status, dict(resp.headers), resp.read()
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers), exc.read()

        proc = None
        try:
            # 1. Plain HTTP / garbage probe against TLS port must not crash or block server
            with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as raw_sock:
                raw_sock.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                try:
                    raw_sock.recv(1024)
                except OSError:
                    pass

            # 2. HTTPS /health reports tls=True
            st_h, _, raw_h = _https("/health")
            self.assertEqual(st_h, 200)
            health = json.loads(raw_h.decode("utf-8"))
            self.assertTrue(health["tls"])

            # 3. HTTPS /api/admin/overview infers https:// scheme automatically
            admin_hdrs = {"Authorization": f"Bearer {self.admin_token}"}
            st_ov, _, raw_ov = _https("/api/admin/overview", headers=admin_hdrs)
            self.assertEqual(st_ov, 200)
            ov = json.loads(raw_ov.decode("utf-8"))
            self.assertTrue(ov["tls"])
            self.assertTrue(ov["public_url"].startswith("https://127.0.0.1:"))

            # 4. HTTPS /join.sh injects https:// HUB_URL
            st_j, _, raw_j = _https("/join.sh")
            self.assertEqual(st_j, 200)
            self.assertIn(f'DEFAULT_HUB_URL="{tls_base}"', raw_j.decode("utf-8"))

            # 5. HTTPS MCP + CF-Connecting-IP + real agent.py --insecure roundtrip
            code_meta = tls_state.create_join_code(name_override="tls-svc", idle_minutes=15)
            agent_wd = tmp_dir / "ops-agent-tls"
            agent_wd.mkdir(parents=True, exist_ok=True)
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(ROOT_DIR / "agents" / "agent.py"),
                    "--hub", tls_base,
                    "--code", code_meta["code"],
                    "--idle", "15",
                    "--workdir", str(agent_wd),
                    "--insecure",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            self.spawned_procs.append(proc)

            deadline = time.time() + 10
            while time.time() < deadline:
                if tls_state.list_targets(include_offline=False):
                    break
                time.sleep(0.15)
            self.assertEqual(len(tls_state.list_targets(include_offline=False)), 1)

            st_mcp, _, raw_mcp = _https(
                "/mcp",
                method="POST",
                body=json.dumps({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "exec_cmd", "arguments": {"target": "tls-svc", "cmd": "echo tls_ok"}},
                }).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {self.admin_token}",
                    "Content-Type": "application/json",
                    "CF-Connecting-IP": "198.51.100.42",
                },
            )
            self.assertEqual(st_mcp, 200)
            mcp_data = json.loads(raw_mcp.decode("utf-8"))
            exec_res = json.loads(mcp_data["result"]["content"][0]["text"])
            self.assertTrue(exec_res["ok"])
            self.assertIn("tls_ok", exec_res["stdout"])

            # Disconnect cleanly over HTTPS
            _https(
                "/mcp",
                method="POST",
                body=json.dumps({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "disconnect_target", "arguments": {"target": "tls-svc"}},
                }).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {self.admin_token}",
                    "Content-Type": "application/json",
                },
            )
            proc.wait(timeout=8)
        finally:
            tls_server.shutdown()
            tls_server.server_close()
            tls_thread.join(timeout=3)

    def test_native_tls_client_ca_mtls(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-mtls-test-"))
        self.temp_dirs.append(tmp_dir)
        srv_pair = self._generate_self_signed_pem(tmp_dir, "server-local")
        cli_pair = self._generate_self_signed_pem(tmp_dir, "client-local")
        if srv_pair is None or cli_pair is None:
            self.skipTest("openssl binary unavailable to generate test certificate")
        srv_cert, srv_key = srv_pair
        cli_cert, cli_key = cli_pair

        ssl_ctx = hub.build_ssl_context(str(srv_cert), str(srv_key), str(cli_cert))
        self.assertIsNotNone(ssl_ctx)

        mtls_state = hub.HubState(token=self.admin_token, offline_after=45, readonly=True)
        mtls_server = hub.OpsHubServer(("127.0.0.1", 0), mtls_state, ssl_context=ssl_ctx)
        mtls_port = mtls_server.server_address[1]
        mtls_url = f"https://127.0.0.1:{mtls_port}/health"
        mtls_thread = threading.Thread(target=mtls_server.serve_forever, daemon=True)
        mtls_thread.start()

        try:
            # Client without client cert must fail TLS handshake
            no_cert_ctx = ssl.create_default_context()
            no_cert_ctx.check_hostname = False
            no_cert_ctx.verify_mode = ssl.CERT_NONE
            with self.assertRaises((urllib.error.URLError, ssl.SSLError, OSError)):
                urllib.request.urlopen(mtls_url, timeout=5, context=no_cert_ctx)

            # Client presenting trusted client cert must succeed
            with_cert_ctx = ssl.create_default_context()
            with_cert_ctx.check_hostname = False
            with_cert_ctx.verify_mode = ssl.CERT_NONE
            with_cert_ctx.load_cert_chain(certfile=str(cli_cert), keyfile=str(cli_key))
            with urllib.request.urlopen(mtls_url, timeout=5, context=with_cert_ctx) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["tls"])
        finally:
            mtls_server.shutdown()
            mtls_server.server_close()
            mtls_thread.join(timeout=3)

    def test_self_signed_auto_cert_generation_and_reuse(self) -> None:
        if hub._find_openssl_bin() is None:
            self.skipTest("openssl binary unavailable")

        parsed = hub.parse_args([
            "--port", "2096",
            "--tls-self-signed",
            "--tls-dir", "/tmp/ops-tls-dir",
            "--public-url", "https://mcp.592222.xyz:2096",
        ])
        self.assertTrue(parsed.tls_self_signed)
        self.assertEqual(parsed.tls_dir, "/tmp/ops-tls-dir")

        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-selfsigned-test-"))
        self.temp_dirs.append(tmp_dir)
        cert1, key1 = hub.ensure_self_signed_cert(
            tls_dir=tmp_dir,
            public_url="https://mcp.592222.xyz:2096",
        )
        self.assertTrue(Path(cert1).is_file())
        self.assertTrue(Path(key1).is_file())
        first_pem = Path(cert1).read_text(encoding="utf-8")

        # Calling again must reuse the existing valid certificate instead of regenerating
        cert2, key2 = hub.ensure_self_signed_cert(
            tls_dir=tmp_dir,
            public_url="https://mcp.592222.xyz:2096",
        )
        self.assertEqual(cert1, cert2)
        self.assertEqual(key1, key2)
        self.assertEqual(Path(cert2).read_text(encoding="utf-8"), first_pem)

        # Must boot a real HTTPS server and respond to /health
        ssl_ctx = hub.build_ssl_context(cert1, key1)
        self.assertIsNotNone(ssl_ctx)
        ss_state = hub.HubState(token=self.admin_token, offline_after=45, readonly=True)
        ss_server = hub.OpsHubServer(("127.0.0.1", 0), ss_state, ssl_context=ssl_ctx)
        ss_port = ss_server.server_address[1]
        ss_thread = threading.Thread(target=ss_server.serve_forever, daemon=True)
        ss_thread.start()
        try:
            client_ctx = ssl.create_default_context()
            client_ctx.check_hostname = False
            client_ctx.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(f"https://127.0.0.1:{ss_port}/health", timeout=5, context=client_ctx) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["tls"])
        finally:
            ss_server.shutdown()
            ss_server.server_close()
            ss_thread.join(timeout=3)

    def test_agent_and_bridge_custom_user_agent_and_proxy_error_extraction(self) -> None:
        captured_uas: list[tuple[str, str]] = []

        class ProxyErrorHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length > 0:
                    self.rfile.read(length)
                captured_uas.append((self.path, self.headers.get("User-Agent", "")))
                payload = json.dumps({
                    "title": "Error 1010: Access denied",
                    "status": 403,
                    "detail": "The site owner has blocked access based on your browser's signature.",
                    "error_code": 1010,
                }).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        mock_srv = HTTPServer(("127.0.0.1", 0), ProxyErrorHandler)
        mock_port = mock_srv.server_address[1]
        mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        mock_thread.start()
        mock_url = f"http://127.0.0.1:{mock_port}"

        try:
            # 1) agent.py sends ops-agent UA and formats RFC 9457 JSON errors (never error=None)
            py_proc = subprocess.run(
                [sys.executable, str(ROOT_DIR / "agents" / "agent.py"), "--hub", mock_url, "--code", "123456"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(py_proc.returncode, 0)
            self.assertIn("REGISTER_FAILED status=403", py_proc.stderr)
            self.assertIn("Error 1010: Access denied", py_proc.stderr)
            self.assertNotIn("error=None", py_proc.stderr)
            self.assertEqual(captured_uas[-1][1], "ops-agent/1.0")

            # 2) agent.mjs sends ops-agent UA and formats RFC 9457 JSON errors
            if shutil.which("node"):
                node_proc = subprocess.run(
                    ["node", str(ROOT_DIR / "agents" / "agent.mjs"), "--hub", mock_url, "--code", "123456"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertNotEqual(node_proc.returncode, 0)
                self.assertIn("REGISTER_FAILED status=403", node_proc.stderr)
                self.assertIn("Error 1010: Access denied", node_proc.stderr)
                self.assertEqual(captured_uas[-1][1], "ops-agent/1.0")

            # 3) mcp_stdio_bridge.py sends ops-mcp-bridge UA and includes proxy error detail
            req_line = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}}) + "\n"
            bridge_proc = subprocess.run(
                [sys.executable, str(ROOT_DIR / "mcp_stdio_bridge.py"), "--url", mock_url],
                input=req_line,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(bridge_proc.returncode, 0)
            resp_obj = json.loads(bridge_proc.stdout.strip().splitlines()[0])
            self.assertEqual(resp_obj["id"], 7)
            self.assertIn("Error 1010: Access denied", resp_obj["error"]["message"])
            self.assertEqual(captured_uas[-1][1], "ops-mcp-bridge/1.0")
        finally:
            mock_srv.shutdown()
            mock_srv.server_close()
            mock_thread.join(timeout=3)

    def _create_fake_cloudflared(self, out_dir: Path, py_body: str) -> Path:
        py_script = out_dir / "fake_cloudflared_impl.py"
        py_script.write_text(py_body, encoding="utf-8")
        if os.name == "nt":
            wrapper = out_dir / "fake_cloudflared.cmd"
            wrapper.write_text(
                f'@echo off\r\n"{sys.executable}" "{py_script}" %*\r\n',
                encoding="utf-8",
            )
            return wrapper
        wrapper = out_dir / "fake_cloudflared.sh"
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n',
            encoding="utf-8",
        )
        os.chmod(wrapper, 0o755)
        return wrapper

    def test_cf_tunnel_arg_parsing_token_id_and_command_builder(self) -> None:
        # Mode normalization & token auto-inference
        self.assertEqual(hub.normalize_cf_tunnel_mode("", ""), "off")
        self.assertEqual(hub.normalize_cf_tunnel_mode("", "eyJtok"), "token")
        self.assertEqual(hub.normalize_cf_tunnel_mode("off", "eyJtok"), "off")
        self.assertEqual(hub.normalize_cf_tunnel_mode("disabled", "eyJtok"), "off")
        self.assertEqual(hub.normalize_cf_tunnel_mode("try", ""), "quick")
        self.assertEqual(hub.normalize_cf_tunnel_mode("named", ""), "token")
        with self.assertRaises(ValueError):
            hub.normalize_cf_tunnel_mode("invalid-mode")

        # Protocol & edge IP normalization
        self.assertEqual(hub.normalize_cf_tunnel_protocol(""), "auto")
        self.assertEqual(hub.normalize_cf_tunnel_protocol("HTTP2"), "http2")
        self.assertEqual(hub.normalize_cf_tunnel_protocol("quic"), "quic")
        with self.assertRaises(ValueError):
            hub.normalize_cf_tunnel_protocol("tcp")

        self.assertEqual(hub.normalize_cf_tunnel_edge_ip(""), "auto")
        self.assertEqual(hub.normalize_cf_tunnel_edge_ip("ipv4"), "4")
        self.assertEqual(hub.normalize_cf_tunnel_edge_ip("6"), "6")
        with self.assertRaises(ValueError):
            hub.normalize_cf_tunnel_edge_ip("5")

        # Non-secret tunnel ID extraction
        raw_tok_obj = {"a": "acct1", "t": "11111111-2222-3333-4444-555555555555", "s": "TOP_SECRET_VALUE"}
        sample_tok = base64.b64encode(json.dumps(raw_tok_obj).encode("utf-8")).decode("ascii").rstrip("=")
        self.assertEqual(hub.extract_cf_tunnel_id(sample_tok), "11111111-2222-3333-4444-555555555555")
        self.assertEqual(hub.extract_cf_tunnel_id("not-a-valid-token"), "")

        # Command builder: quick HTTP vs quick HTTPS
        q_cmd, q_env = hub.build_cloudflared_command(
            bin_path="/usr/local/bin/cloudflared",
            mode="quick",
            origin_url="http://127.0.0.1:8787",
            protocol="http2",
            edge_ip_version="4",
        )
        self.assertEqual(
            q_cmd,
            [
                "/usr/local/bin/cloudflared",
                "--no-autoupdate",
                "tunnel",
                "--protocol",
                "http2",
                "--edge-ip-version",
                "4",
                "--url",
                "http://127.0.0.1:8787",
            ],
        )
        self.assertEqual(q_env, {})

        q_tls_cmd, _ = hub.build_cloudflared_command(
            bin_path="/usr/local/bin/cloudflared",
            mode="quick",
            origin_url="https://127.0.0.1:2096",
        )
        self.assertIn("--no-tls-verify", q_tls_cmd)
        self.assertIn("https://127.0.0.1:2096", q_tls_cmd)

        # Command builder: token passed exclusively via TUNNEL_TOKEN env (never CLI argv)
        t_cmd, t_env = hub.build_cloudflared_command(
            bin_path="/usr/local/bin/cloudflared",
            mode="token",
            token=sample_tok,
            protocol="http2",
        )
        self.assertEqual(
            t_cmd,
            ["/usr/local/bin/cloudflared", "--no-autoupdate", "tunnel", "--protocol", "http2", "run"],
        )
        self.assertNotIn(sample_tok, " ".join(t_cmd))
        self.assertEqual(t_env, {"TUNNEL_TOKEN": sample_tok})

        with self.assertRaises(ValueError):
            hub.build_cloudflared_command("/usr/local/bin/cloudflared", mode="token", token="")

        # CLI args & release update manifest
        parsed = hub.parse_args([
            "--cf-tunnel", "token",
            "--cf-tunnel-token", sample_tok,
            "--cf-tunnel-protocol", "http2",
            "--cf-tunnel-edge-ip-version", "4",
            "--cf-tunnel-bin", "/opt/bin/cloudflared",
            "--cf-tunnel-no-tls-verify",
        ])
        self.assertEqual(parsed.cf_tunnel, "token")
        self.assertEqual(parsed.cf_tunnel_token, sample_tok)
        self.assertEqual(parsed.cf_tunnel_protocol, "http2")
        self.assertEqual(parsed.cf_tunnel_edge_ip_version, "4")
        self.assertEqual(parsed.cf_tunnel_bin, "/opt/bin/cloudflared")
        self.assertTrue(parsed.cf_tunnel_no_tls_verify)
        self.assertIn("deploy/install.sh", hub.UPDATE_FILES)
        self.assertIn("deploy/setup_cf_tunnel.sh", hub.UPDATE_FILES)
        self.assertIn("deploy/docker-compose.cf-tunnel.yml", hub.UPDATE_FILES)
        self.assertIn("deploy/install.sh", hub.EXECUTABLE_FILES)
        self.assertIn("deploy/setup_cf_tunnel.sh", hub.EXECUTABLE_FILES)

        # Config mode normalization, command builder, and ingress log hostname extraction
        self.assertEqual(hub.normalize_cf_tunnel_mode("", "", "/etc/ops-mcp-hub/cloudflared/config.yml"), "config")
        self.assertEqual(hub.normalize_cf_tunnel_mode("oauth"), "config")
        c_cmd, c_env = hub.build_cloudflared_command(
            bin_path="/usr/local/bin/cloudflared",
            mode="config",
            config_path="/etc/ops-mcp-hub/cloudflared/config.yml",
            protocol="http2",
            edge_ip_version="4",
        )
        self.assertEqual(
            c_cmd,
            [
                "/usr/local/bin/cloudflared",
                "--no-autoupdate",
                "tunnel",
                "--config",
                "/etc/ops-mcp-hub/cloudflared/config.yml",
                "--protocol",
                "http2",
                "--edge-ip-version",
                "4",
                "run",
            ],
        )
        self.assertEqual(c_env, {})
        with self.assertRaises(ValueError):
            hub.build_cloudflared_command("/usr/local/bin/cloudflared", mode="config", config_path="")

        # Ingress hostname parser covers escaped quoted JSON, unquoted JSON, and JSON logs
        escaped_line = (
            '2026-12-06T13:40:00Z INF Updated to new configuration '
            'config="{\\"ingress\\":[{\\"hostname\\":\\"other.example.com\\",\\"service\\":\\"http://127.0.0.1:9000\\"},'
            '{\\"hostname\\":\\"ops.example.com\\",\\"service\\":\\"http://127.0.0.1:8787\\"},'
            '{\\"service\\":\\"http_status:404\\"}]}" version=1'
        )
        self.assertEqual(
            hub.extract_ingress_hostname(escaped_line, "http://127.0.0.1:8787"),
            "https://ops.example.com",
        )
        unquoted_line = (
            'INF Updated to new configuration '
            'config={"ingress":[{"hostname":"*.wild.example.com","service":"http://127.0.0.1:8787"},'
            '{"hostname":"hub.example.com","service":"http://localhost:8787"},{"service":"http_status:404"}]} version=2'
        )
        self.assertEqual(
            hub.extract_ingress_hostname(unquoted_line, "http://127.0.0.1:8787"),
            "https://hub.example.com",
        )
        json_log_line = json.dumps({
            "level": "info",
            "message": "Updated to new configuration",
            "config": json.dumps({
                "ingress": [
                    {"hostname": "json-hub.example.com", "service": "http://127.0.0.1:8787"},
                    {"service": "http_status:404"},
                ]
            }),
        })
        self.assertEqual(
            hub.extract_ingress_hostname(json_log_line, "http://127.0.0.1:8787"),
            "https://json-hub.example.com",
        )

    def test_cf_tunnel_disabled_endpoints_and_web_ui_presence(self) -> None:
        st_h, _, raw_h = self._http("/health")
        self.assertEqual(st_h, 200)
        health = json.loads(raw_h.decode("utf-8"))
        self.assertEqual(health["tunnel"], {"enabled": False, "mode": "off", "status": "disabled"})

        # Unauthorized access blocked
        st_u, _, _ = self._http("/api/admin/tunnel")
        self.assertEqual(st_u, 401)
        st_ur, _, _ = self._http("/api/admin/tunnel/reconnect", method="POST", body=b"{}")
        self.assertEqual(st_ur, 401)

        admin_hdrs = {"Authorization": f"Bearer {self.admin_token}"}
        st_t, _, raw_t = self._http("/api/admin/tunnel", headers=admin_hdrs)
        self.assertEqual(st_t, 200)
        td = json.loads(raw_t.decode("utf-8"))
        self.assertTrue(td["ok"])
        self.assertFalse(td["tunnel"]["enabled"])
        self.assertEqual(td["tunnel"]["status"], "disabled")
        self.assertEqual(td["tunnel"]["logs"], [])

        st_r, _, raw_r = self._http(
            "/api/admin/tunnel/reconnect",
            method="POST",
            body=b"{}",
            headers=admin_hdrs,
        )
        self.assertEqual(st_r, 400)
        self.assertFalse(json.loads(raw_r.decode("utf-8"))["ok"])

        st_ui, _, raw_ui = self._http("/")
        self.assertEqual(st_ui, 200)
        html = raw_ui.decode("utf-8")
        self.assertIn("tab-tunnel", html)
        self.assertIn("tunnelBadge", html)
        self.assertIn("/api/admin/tunnel/reconnect", html)

    def test_cf_tunnel_quick_mode_lifecycle_public_url_and_reconnect(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-cf-quick-"))
        self.temp_dirs.append(tmp_dir)
        counter_file = tmp_dir / "run_count.txt"
        fake_py = f"""
import pathlib, signal, sys, time
counter = pathlib.Path({str(counter_file)!r})
n = int(counter.read_text().strip()) + 1 if counter.exists() else 1
counter.write_text(str(n))
stop = False
def _stop(*_a):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
print("INF Initial protocol http2", flush=True)
print(f"|  https://quick-demo-run{{n}}.trycloudflare.com  |", flush=True)
loc = "hkg01" if n == 1 else "nrt05"
print(f"INF Registered tunnel connection connIndex=0 location={{loc}} protocol=http2", flush=True)
deadline = time.time() + 25
while not stop and time.time() < deadline:
    time.sleep(0.05)
"""
        fake_bin = self._create_fake_cloudflared(tmp_dir, fake_py)

        q_state = hub.HubState(token=self.admin_token, offline_after=45, readonly=True)
        q_server = hub.OpsHubServer(("127.0.0.1", 0), q_state)
        q_port = q_server.server_address[1]
        q_base = f"http://127.0.0.1:{q_port}"
        mgr = hub.CloudflareTunnelManager(
            mode="quick",
            origin_url=q_base,
            bin_path=str(fake_bin),
            protocol="http2",
            on_public_url=q_state.set_tunnel_public_url,
            base_backoff=0.1,
            max_backoff=0.5,
        )
        q_state.tunnel_manager = mgr
        q_thread = threading.Thread(target=q_server.serve_forever, daemon=True)
        q_thread.start()

        def _req(path: str, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None):
            req = urllib.request.Request(f"{q_base}{path}", data=body, headers=headers or {}, method=method)
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as exc:
                return exc.code, exc.read()

        admin_hdrs = {"Authorization": f"Bearer {self.admin_token}"}
        try:
            self.assertTrue(mgr.start(wait_ready_seconds=8.0))

            # /health shows quick tunnel running
            st_h, raw_h = _req("/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(
                json.loads(raw_h.decode("utf-8"))["tunnel"],
                {"enabled": True, "mode": "quick", "status": "running"},
            )

            # /api/admin/overview & /join.sh & join commands automatically use trycloudflare URL
            st_ov, raw_ov = _req("/api/admin/overview", headers=admin_hdrs)
            self.assertEqual(st_ov, 200)
            ov = json.loads(raw_ov.decode("utf-8"))
            self.assertEqual(ov["public_url"], "https://quick-demo-run1.trycloudflare.com")
            self.assertEqual(ov["tunnel"]["edge_locations"], ["hkg01"])
            self.assertEqual(ov["tunnel"]["active_protocol"], "http2")
            self.assertEqual(ov["tunnel"]["active_connections"], 1)

            st_j, raw_j = _req("/join.sh")
            self.assertEqual(st_j, 200)
            self.assertIn('DEFAULT_HUB_URL="https://quick-demo-run1.trycloudflare.com"', raw_j.decode("utf-8"))

            st_code, raw_code = _req(
                "/api/admin/code",
                method="POST",
                body=b"{}",
                headers={**admin_hdrs, "Content-Type": "application/json"},
            )
            self.assertEqual(st_code, 200)
            code_res = json.loads(raw_code.decode("utf-8"))
            self.assertIn("https://quick-demo-run1.trycloudflare.com/join.sh", code_res["commands"]["wget"])

            # /api/admin/tunnel includes logs
            st_t, raw_t = _req("/api/admin/tunnel", headers=admin_hdrs)
            self.assertEqual(st_t, 200)
            td = json.loads(raw_t.decode("utf-8"))
            self.assertTrue(any("quick-demo-run1.trycloudflare.com" in line for line in td["tunnel"]["logs"]))

            # Trigger one-click reconnect and confirm updated URL + edge location + restart_count
            st_rec, raw_rec = _req("/api/admin/tunnel/reconnect", method="POST", body=b"{}", headers=admin_hdrs)
            self.assertEqual(st_rec, 200)
            self.assertTrue(json.loads(raw_rec.decode("utf-8"))["ok"])

            deadline = time.time() + 10.0
            updated_ok = False
            while time.time() < deadline:
                _, raw_t2 = _req("/api/admin/tunnel", headers=admin_hdrs)
                t2 = json.loads(raw_t2.decode("utf-8"))["tunnel"]
                if (
                    t2["status"] == "running"
                    and t2["public_url"] == "https://quick-demo-run2.trycloudflare.com"
                    and t2["restart_count"] >= 1
                ):
                    self.assertEqual(t2["edge_locations"], ["nrt05"])
                    updated_ok = True
                    break
                time.sleep(0.15)
            self.assertTrue(updated_ok, "Tunnel did not reconnect with new Quick Tunnel URL in time")

            st_j2, raw_j2 = _req("/join.sh")
            self.assertEqual(st_j2, 200)
            self.assertIn('DEFAULT_HUB_URL="https://quick-demo-run2.trycloudflare.com"', raw_j2.decode("utf-8"))
        finally:
            q_server.shutdown()
            q_server.server_close()
            q_thread.join(timeout=5)
            self.assertEqual(mgr.get_status()["status"], "stopped")

    def test_cf_tunnel_token_mode_security_auto_restart_and_cf_visitor(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-cf-token-"))
        self.temp_dirs.append(tmp_dir)
        counter_file = tmp_dir / "tok_runs.txt"
        tok_payload = {
            "a": "acct_demo",
            "t": "abcd1234-5678-90ef-abcd-1234567890ef",
            "s": "SUPER_SECRET_TUNNEL_KEY_999",
        }
        secret_token = base64.b64encode(json.dumps(tok_payload).encode("utf-8")).decode("ascii")
        fake_py = f"""
import os, pathlib, signal, sys, time
tok = os.environ.get("TUNNEL_TOKEN", "")
if not tok or tok in " ".join(sys.argv):
    print("ERR token missing from env or leaked in argv", flush=True)
    sys.exit(99)
counter = pathlib.Path({str(counter_file)!r})
n = int(counter.read_text().strip()) + 1 if counter.exists() else 1
counter.write_text(str(n))
stop = False
def _stop(*_a):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
print(f"INF debug echo should be scrubbed: {{tok}}", flush=True)
if n == 1:
    print("ERR transient dial timeout to edge", flush=True)
    sys.exit(1)
print("INF Registered tunnel connection connIndex=0 location=sin02 protocol=http2", flush=True)
deadline = time.time() + 25
while not stop and time.time() < deadline:
    time.sleep(0.05)
"""
        fake_bin = self._create_fake_cloudflared(tmp_dir, fake_py)

        t_state = hub.HubState(token=self.admin_token, offline_after=45, readonly=True)
        t_server = hub.OpsHubServer(("127.0.0.1", 0), t_state)
        t_port = t_server.server_address[1]
        t_base = f"http://127.0.0.1:{t_port}"
        mgr = hub.CloudflareTunnelManager(
            mode="token",
            origin_url=t_base,
            token=secret_token,
            bin_path=str(fake_bin),
            protocol="http2",
            base_backoff=0.15,
            max_backoff=0.5,
        )
        t_state.tunnel_manager = mgr
        t_thread = threading.Thread(target=t_server.serve_forever, daemon=True)
        t_thread.start()

        def _req(path: str, headers: dict[str, str] | None = None):
            req = urllib.request.Request(f"{t_base}{path}", headers=headers or {}, method="GET")
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read()

        admin_hdrs = {"Authorization": f"Bearer {self.admin_token}"}
        try:
            mgr.start(wait_ready_seconds=0.0)
            deadline = time.time() + 10.0
            connected = False
            tunnel_payload: dict = {}
            while time.time() < deadline:
                _, raw = _req("/api/admin/tunnel", headers=admin_hdrs)
                tunnel_payload = json.loads(raw.decode("utf-8"))
                t_info = tunnel_payload["tunnel"]
                if t_info["status"] == "running" and t_info["restart_count"] >= 1:
                    connected = True
                    break
                time.sleep(0.15)
            self.assertTrue(connected, f"Token tunnel failed to auto-recover: {tunnel_payload}")

            t_info = tunnel_payload["tunnel"]
            self.assertEqual(t_info["mode"], "token")
            self.assertEqual(t_info["tunnel_id"], "abcd1234-5678-90ef-abcd-1234567890ef")
            self.assertEqual(t_info["edge_locations"], ["sin02"])
            self.assertEqual(t_info["active_protocol"], "http2")
            self.assertEqual(t_info["last_error"], "")

            # Ensure raw token and secret are NEVER exposed in status or logs
            serialized = json.dumps(tunnel_payload)
            self.assertNotIn(secret_token, serialized)
            self.assertNotIn("SUPER_SECRET_TUNNEL_KEY_999", serialized)
            self.assertIn("[REDACTED]", serialized)

            # Verify CF-Visitor header infers https:// when X-Forwarded-Proto & public_url are absent
            st_cf, raw_cf = _req(
                "/api/admin/overview",
                headers={
                    **admin_hdrs,
                    "Host": "ops-tunnel.example.com",
                    "CF-Visitor": '{"scheme":"https"}',
                },
            )
            self.assertEqual(st_cf, 200)
            ov_cf = json.loads(raw_cf.decode("utf-8"))
            self.assertEqual(ov_cf["public_url"], "https://ops-tunnel.example.com")
        finally:
            t_server.shutdown()
            t_server.server_close()
            t_thread.join(timeout=5)
            self.assertEqual(mgr.get_status()["status"], "stopped")

    def test_cf_tunnel_token_auto_domain_and_config_mode_e2e(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-cf-auto-"))
        self.temp_dirs.append(tmp_dir)

        # 1) Token mode WITHOUT --public-url auto-discovers fixed hostname from cloudflared ingress log
        tok_payload = {
            "a": "acct_auto",
            "t": "22222222-3333-4444-5555-666666666666",
            "s": "SECRET_AUTO_999",
        }
        tok = base64.b64encode(json.dumps(tok_payload).encode("utf-8")).decode("ascii")
        token_py = """
import signal, time
stop = False
def _stop(*_a):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
print('INF Updated to new configuration config="{\\\\"ingress\\\\":[{\\\\"hostname\\\\":\\\\"auto-ops.example.com\\\\",\\\\"service\\\\":\\\\"http://127.0.0.1:8787\\\\"},{\\\\"service\\\\":\\\\"http_status:404\\\\"}]}" version=1', flush=True)
print('INF Registered tunnel connection connIndex=0 location=hkg02 protocol=http2', flush=True)
deadline = time.time() + 20
while not stop and time.time() < deadline:
    time.sleep(0.05)
"""
        tok_bin = self._create_fake_cloudflared(tmp_dir / "tok_bin" if False else tmp_dir, token_py)
        st1 = hub.HubState(token=self.admin_token, offline_after=45, readonly=True)
        srv1 = hub.OpsHubServer(("127.0.0.1", 0), st1)
        p1 = srv1.server_address[1]
        mgr1 = hub.CloudflareTunnelManager(
            mode="token",
            origin_url=f"http://127.0.0.1:{p1}",
            token=tok,
            bin_path=str(tok_bin),
            protocol="http2",
            on_public_url=st1.set_tunnel_public_url,
            base_backoff=0.1,
            max_backoff=0.5,
        )
        st1.tunnel_manager = mgr1
        th1 = threading.Thread(target=srv1.serve_forever, daemon=True)
        th1.start()
        try:
            self.assertTrue(mgr1.start(wait_ready_seconds=8.0))
            deadline = time.time() + 5.0
            while time.time() < deadline and not st1.get_effective_public_url():
                time.sleep(0.05)
            self.assertEqual(st1.get_effective_public_url(), "https://auto-ops.example.com")
            with urllib.request.urlopen(f"http://127.0.0.1:{p1}/join.sh", timeout=5) as resp:
                self.assertIn('DEFAULT_HUB_URL="https://auto-ops.example.com"', resp.read().decode("utf-8"))
        finally:
            srv1.shutdown()
            srv1.server_close()
            th1.join(timeout=5)

        # 2) Config mode (browser OAuth local config.yml)
        cfg_dir = tmp_dir / "cfg_mode"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_yml = cfg_dir / "config.yml"
        cfg_yml.write_text(
            "tunnel: 99999999-8888-7777-6666-555555555555\n"
            f"credentials-file: {cfg_dir / 'cred.json'}\n\n"
            "ingress:\n"
            "  - hostname: oauth-ops.example.com\n"
            "    service: http://127.0.0.1:8787\n"
            "  - service: http_status:404\n",
            encoding="utf-8",
        )
        tid_parsed, url_parsed = hub.extract_cf_config_info(str(cfg_yml))
        self.assertEqual(tid_parsed, "99999999-8888-7777-6666-555555555555")
        self.assertEqual(url_parsed, "https://oauth-ops.example.com")

        cfg_py = """
import signal, sys, time
if "--config" not in sys.argv or "run" not in sys.argv:
    sys.exit(88)
stop = False
def _stop(*_a):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
print("INF Registered tunnel connection connIndex=0 location=nrt01 protocol=http2", flush=True)
deadline = time.time() + 20
while not stop and time.time() < deadline:
    time.sleep(0.05)
"""
        cfg_bin = self._create_fake_cloudflared(cfg_dir, cfg_py)
        st2 = hub.HubState(token=self.admin_token, offline_after=45, readonly=True)
        srv2 = hub.OpsHubServer(("127.0.0.1", 0), st2)
        p2 = srv2.server_address[1]
        mgr2 = hub.CloudflareTunnelManager(
            mode="config",
            origin_url=f"http://127.0.0.1:{p2}",
            config_path=str(cfg_yml),
            bin_path=str(cfg_bin),
            protocol="http2",
            on_public_url=st2.set_tunnel_public_url,
            base_backoff=0.1,
            max_backoff=0.5,
        )
        st2.tunnel_manager = mgr2
        th2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        th2.start()
        try:
            self.assertTrue(mgr2.start(wait_ready_seconds=8.0))
            info = mgr2.get_status(include_logs=True)
            self.assertEqual(info["mode"], "config")
            self.assertEqual(info["status"], "running")
            self.assertEqual(info["tunnel_id"], "99999999-8888-7777-6666-555555555555")
            self.assertEqual(info["public_url"], "https://oauth-ops.example.com")
            self.assertEqual(info["edge_locations"], ["nrt01"])
            self.assertEqual(st2.get_effective_public_url(), "https://oauth-ops.example.com")
            with urllib.request.urlopen(f"http://127.0.0.1:{p2}/health", timeout=5) as resp:
                h = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(h["tunnel"], {"enabled": True, "mode": "config", "status": "running"})
        finally:
            srv2.shutdown()
            srv2.server_close()
            th2.join(timeout=5)
            self.assertEqual(mgr2.get_status()["status"], "stopped")

    def test_interactive_install_sh_all_four_modes(self) -> None:
        sh_bin = self._find_posix_sh()
        if not sh_bin:
            self.skipTest("POSIX bash unavailable")
        bash_bin = str(Path(sh_bin).parent / ("bash.exe" if os.name == "nt" else "bash"))
        if not Path(bash_bin).is_file():
            bash_bin = shutil.which("bash") or ""
        if not bash_bin:
            self.skipTest("bash executable unavailable")

        tmp_root = Path(tempfile.mkdtemp(prefix="ops-install-sh-"))
        self.temp_dirs.append(tmp_root)
        fake_home = tmp_root / "home"
        fake_home.mkdir()

        fake_cf_py = tmp_root / "fake_cf_cli.py"
        fake_cf_py.write_text(
            """
import json, os, pathlib, sys
args = sys.argv[1:]
if "--version" in args:
    print("cloudflared version 2026.2.0")
    sys.exit(0)
if "login" in args:
    cert_dir = pathlib.Path(os.environ["HOME"]) / ".cloudflared"
    cert_dir.mkdir(parents=True, exist_ok=True)
    (cert_dir / "cert.pem").write_text("-----BEGIN ARGO TUNNEL TOKEN-----\\nFAKE\\n-----END ARGO TUNNEL TOKEN-----\\n")
    print("You have successfully logged in.")
    sys.exit(0)
if "create" in args:
    assert os.environ.get("TUNNEL_ORIGIN_CERT"), "TUNNEL_ORIGIN_CERT missing"
    cred_path = pathlib.Path(args[args.index("--credentials-file") + 1])
    uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    cred_path.write_text(json.dumps({"TunnelID": uuid, "AccountTag": "acc", "TunnelSecret": "sec"}))
    print(f"Created tunnel {args[-1]} with id {uuid}")
    sys.exit(0)
if "route" in args and "dns" in args:
    assert os.environ.get("TUNNEL_ORIGIN_CERT"), "TUNNEL_ORIGIN_CERT missing"
    print(f"Added CNAME {args[-1]}")
    sys.exit(0)
if "validate" in args:
    print("OK")
    sys.exit(0)
sys.exit(0)
""",
            encoding="utf-8",
        )
        fake_cf = tmp_root / "cloudflared"
        fake_cf.write_bytes(
            f'#!/bin/sh\nexec "{self._to_posix_path(sys.executable)}" "{self._to_posix_path(fake_cf_py)}" "$@"\n'.encode("utf-8")
        )
        os.chmod(fake_cf, 0o755)

        install_sh = self._to_posix_path(ROOT_DIR / "deploy" / "install.sh")
        base_env = os.environ.copy()
        base_env["OPS_HUB_USE_STDIN"] = "1"
        base_env["HOME"] = self._to_posix_path(fake_home)
        if os.name == "nt":
            # Ensure Git Bash can resolve coreutils (cp/mkdir/sed/tr) and python3
            py_shim_dir = tmp_root / "pybin"
            py_shim_dir.mkdir()
            py3_shim = py_shim_dir / "python3"
            py3_shim.write_bytes(
                f'#!/bin/sh\nexec "{self._to_posix_path(sys.executable)}" "$@"\n'.encode("utf-8")
            )
            os.chmod(py3_shim, 0o755)
            git_usr_bin = str(Path(sh_bin).parent)
            base_env["PATH"] = f"{py_shim_dir}{os.pathsep}{git_usr_bin}{os.pathsep}{base_env.get('PATH', '')}"

        # Option 1: Interactive Token mode (only pick 1 + paste full cloudflared command)
        inst1, env1 = tmp_root / "inst1", tmp_root / "env1.env"
        tok1 = base64.b64encode(
            json.dumps({"a": "acc", "t": "12345678-1234-1234-1234-1234567890ab", "s": "sec"}).encode("utf-8")
        ).decode("ascii")
        r1 = subprocess.run(
            [
                bash_bin, install_sh,
                "--install-dir", self._to_posix_path(inst1),
                "--env-file", self._to_posix_path(env1),
                "--bin", self._to_posix_path(fake_cf),
                "--skip-install", "--no-restart",
            ],
            input=f"1\nsudo cloudflared service install {tok1}\n",
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=base_env,
            timeout=30,
        )
        self.assertEqual(r1.returncode, 0, f"Option 1 failed:\n{r1.stdout}\n{r1.stderr}")
        t1 = env1.read_text(encoding="utf-8")
        self.assertIn("MCP_HUB_HOST=127.0.0.1\n", t1)
        self.assertIn("MCP_HUB_CF_TUNNEL=token\n", t1)
        self.assertIn(f"MCP_HUB_CF_TUNNEL_TOKEN={tok1}\n", t1)
        self.assertIn("MCP_HUB_CF_TUNNEL_PROTOCOL=http2\n", t1)
        self.assertTrue((inst1 / "deploy" / "install.sh").is_file())
        for agent_name in ("join.sh", "join.ps1", "agent.py", "agent.mjs", "agent.sh", "agent.ps1"):
            self.assertTrue(
                (inst1 / "agents" / agent_name).is_file(),
                f"deploy_server.sh must copy agents/{agent_name}",
            )
        self.assertNotIn(b"\r\n", (inst1 / "agents" / "join.sh").read_bytes())
        self.assertNotIn(b"\r\n", (inst1 / "agents" / "agent.sh").read_bytes())
        self.assertFalse((inst1 / "agents" / "__pycache__").exists())

        # Option 2: Interactive Browser OAuth auto-login (only pick 2 + enter domain)
        inst2, env2, cfg2 = tmp_root / "inst2", tmp_root / "env2.env", tmp_root / "cf_cfg2"
        r2 = subprocess.run(
            [
                bash_bin, install_sh,
                "--install-dir", self._to_posix_path(inst2),
                "--env-file", self._to_posix_path(env2),
                "--config-dir", self._to_posix_path(cfg2),
                "--bin", self._to_posix_path(fake_cf),
                "--skip-install", "--no-restart",
            ],
            input="2\noauth.example.com\n",
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=base_env,
            timeout=30,
        )
        self.assertEqual(r2.returncode, 0, f"Option 2 failed:\n{r2.stdout}\n{r2.stderr}")
        t2 = env2.read_text(encoding="utf-8")
        self.assertIn("MCP_HUB_CF_TUNNEL=config\n", t2)
        self.assertIn("MCP_HUB_PUBLIC_URL=https://oauth.example.com\n", t2)
        self.assertTrue((cfg2 / "config.yml").is_file())
        yml2 = (cfg2 / "config.yml").read_text(encoding="utf-8")
        self.assertIn("tunnel: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", yml2)
        self.assertIn("hostname: oauth.example.com", yml2)
        self.assertIn("service: http://127.0.0.1:8787", yml2)

        # Option 3: Interactive Quick mode (only pick 3!)
        inst3, env3 = tmp_root / "inst3", tmp_root / "env3.env"
        r3 = subprocess.run(
            [
                bash_bin, install_sh,
                "--install-dir", self._to_posix_path(inst3),
                "--env-file", self._to_posix_path(env3),
                "--bin", self._to_posix_path(fake_cf),
                "--skip-install", "--no-restart",
            ],
            input="3\n",
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=base_env,
            timeout=30,
        )
        self.assertEqual(r3.returncode, 0, f"Option 3 failed:\n{r3.stdout}\n{r3.stderr}")
        t3 = env3.read_text(encoding="utf-8")
        self.assertIn("MCP_HUB_CF_TUNNEL=quick\n", t3)
        self.assertIn("MCP_HUB_HOST=127.0.0.1\n", t3)

        # Option 4: Interactive Direct mode (pick 4 + Enter for default port 8787)
        inst4, env4 = tmp_root / "inst4", tmp_root / "env4.env"
        r4 = subprocess.run(
            [
                bash_bin, install_sh,
                "--install-dir", self._to_posix_path(inst4),
                "--env-file", self._to_posix_path(env4),
                "--no-restart",
            ],
            input="4\n\n",
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=base_env,
            timeout=30,
        )
        self.assertEqual(r4.returncode, 0, f"Option 4 failed:\n{r4.stdout}\n{r4.stderr}")
        t4 = env4.read_text(encoding="utf-8")
        self.assertIn("MCP_HUB_CF_TUNNEL=off\n", t4)
        self.assertIn("MCP_HUB_PORT=8787\n", t4)

    def test_permanent_join_code_lifecycle_agents_and_persistence(self) -> None:
        admin_hdrs = {
            "Authorization": f"Bearer {self.admin_token}",
            "Content-Type": "application/json",
        }

        # 1. Create permanent join code via MCP tool (even if schema defaults are also sent)
        created = self._tool_call(
            "create_join_command",
            {
                "name": "perm-svc",
                "permanent": True,
                "ttl_minutes": 10,
                "idle_minutes": 30,
                "max_uses": 1,
            },
        )
        self.assertFalse(created["isError"])
        cdata = created["data"]
        perm_code = cdata["code"]
        self.assertTrue(perm_code.startswith("perm_"))
        self.assertGreaterEqual(len(perm_code), 20)
        self.assertTrue(cdata["permanent"])
        self.assertEqual(cdata["ttl_minutes"], 0)
        self.assertEqual(cdata["idle_minutes"], 0)
        self.assertEqual(cdata["max_uses"], 0)
        self.assertIsNone(cdata["expires_at"])
        self.assertIn(f"--code {perm_code}", cdata["commands"]["wget"])
        self.assertIn("--idle 0", cdata["commands"]["wget"])
        self.assertIn("--idle 0", cdata["commands"]["curl"])

        # 2. Verify list_join_codes fields and that permanent codes cannot be renewed
        listed = self._tool_call("list_join_codes", {})["data"]
        by_code = {item["code"]: item for item in listed["codes"]}
        pitem = by_code[perm_code]
        self.assertEqual(pitem["status"], "active")
        self.assertTrue(pitem["permanent"])
        self.assertEqual(pitem["max_uses"], 0)
        self.assertIsNone(pitem["expires_at"])
        self.assertIsNone(pitem["remaining_seconds"])
        self.assertIsNone(pitem["remaining_uses"])
        self.assertFalse(pitem["can_renew"])

        renew_fail = self._tool_call("renew_join_code", {"code": perm_code})
        self.assertTrue(renew_fail["isError"])
        self.assertIn("no expiration", renew_fail["data"]["error"])

        # Permanent code stays active even if created 30 days ago
        with self.state.lock:
            self.state.join_codes[perm_code]["created_at"] = time.time() - 30 * 86400
            self.state.cleanup_expired_codes()
            self.assertIn(perm_code, self.state.join_codes)

        # 3. Connect multiple real agents (Python without --idle, Node with --idle 0) using the SAME permanent code
        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_perm_"))
        self.temp_dirs.append(tmp_parent)
        py_wd = tmp_parent / "ops-agent-perm-py"
        py_wd.mkdir(parents=True)
        py_proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT_DIR / "agents" / "agent.py"),
                "--hub",
                self.base_url,
                "--code",
                perm_code,
                "--workdir",
                str(py_wd),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(py_proc)

        py_tgt = self._wait_for_target("perm-svc")
        self.assertEqual(py_tgt["idle_minutes"], 0)
        self.assertIsNone(py_tgt["idle_remaining_seconds"])
        self.assertIsNone(py_tgt["idle_expires_at"])

        py_exec = self._tool_call("exec_cmd", {"target": "perm-svc", "cmd": "echo perm_py_ok"})
        self.assertFalse(py_exec["isError"])
        self.assertIn("perm_py_ok", py_exec["data"]["stdout"])

        node_proc = None
        node_wd = tmp_parent / "ops-agent-perm-node"
        if shutil.which("node"):
            node_wd.mkdir(parents=True)
            node_proc = subprocess.Popen(
                [
                    "node",
                    str(ROOT_DIR / "agents" / "agent.mjs"),
                    "--hub",
                    self.base_url,
                    "--code",
                    perm_code,
                    "--idle",
                    "0",
                    "--workdir",
                    str(node_wd),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.spawned_procs.append(node_proc)

            node_tgt = self._wait_for_target("perm-svc-2")
            self.assertEqual(node_tgt["idle_minutes"], 0)
            self.assertIsNone(node_tgt["idle_remaining_seconds"])
            self.assertIsNone(node_tgt["idle_expires_at"])

            node_exec = self._tool_call("exec_cmd", {"target": "perm-svc-2", "cmd": "echo perm_node_ok"})
            self.assertFalse(node_exec["isError"])
            self.assertIn("perm_node_ok", node_exec["data"]["stdout"])

        # Line protocol registration without idle_minutes also inherits IDLE_MINUTES=0
        sh_proc = None
        sh_wd = tmp_parent / "ops-agent-perm-sh"
        sh_bin = self._find_posix_sh()
        if sh_bin and shutil.which("curl"):
            sh_wd.mkdir(parents=True)
            sh_env = dict(os.environ)
            sh_dir = str(Path(sh_bin).resolve().parent)
            sh_env["PATH"] = f"{sh_dir}{os.pathsep}{sh_env.get('PATH', '')}"
            sh_proc = subprocess.Popen(
                [
                    sh_bin,
                    self._to_posix_path(ROOT_DIR / "agents" / "agent.sh"),
                    "--hub",
                    self.base_url,
                    "--code",
                    perm_code,
                    "--name",
                    "perm-sh",
                    "--workdir",
                    self._to_posix_path(sh_wd),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=sh_env,
            )
            self.spawned_procs.append(sh_proc)
            sh_tgt = self._wait_for_target("perm-sh")
            self.assertEqual(sh_tgt["idle_minutes"], 0)
            self.assertIsNone(sh_tgt["idle_remaining_seconds"])
            self.assertIsNone(sh_tgt["idle_expires_at"])
            sh_exec = self._tool_call("exec_cmd", {"target": "perm-sh", "cmd": "echo perm_sh_ok"})
            self.assertFalse(sh_exec["isError"])
            self.assertIn("perm_sh_ok", sh_exec["data"]["stdout"])
        else:
            reg_line = (
                f"code={perm_code}\n"
                f"hostname=perm-line-host\n"
                f"name=perm-line\n"
                f"os=Linux\n"
                f"arch=x86_64\n"
                f"runtime=posix-sh\n"
                f"user=root\n"
            ).encode("utf-8")
            st_line, _, raw_line = self._http("/api/agent/register?proto=line", method="POST", body=reg_line)
            self.assertEqual(st_line, 200)
            kv_line = hub._parse_line_kv(raw_line)
            self.assertEqual(kv_line["STATUS"], "OK")
            self.assertEqual(kv_line["IDLE_MINUTES"], "0")
            with self.state.lock:
                self.state.agents[kv_line["AGENT_ID"]].disconnected = True

        # Code is STILL active after multiple uses
        listed_mid = self._tool_call("list_join_codes", {})["data"]
        mid_item = next(i for i in listed_mid["codes"] if i["code"] == perm_code)
        self.assertEqual(mid_item["status"], "active")
        self.assertGreaterEqual(mid_item["uses"], 2)

        # 4. Revoke permanent code with disconnect_targets=True -> rejects new joins & stops connected agents
        st_rev, _, raw_rev = self._http(
            "/api/admin/codes/revoke",
            method="POST",
            body=json.dumps({"code": perm_code, "disconnect_targets": True}).encode("utf-8"),
            headers=admin_hdrs,
        )
        self.assertEqual(st_rev, 200)
        rev_data = json.loads(raw_rev.decode("utf-8"))
        self.assertTrue(rev_data["ok"])
        self.assertEqual(rev_data["status"], "revoked")
        self.assertGreaterEqual(rev_data["disconnected_count"], 1)

        py_out, _ = py_proc.communicate(timeout=8)
        self.assertEqual(py_proc.returncode, 0)
        self.assertIn("idle=never", py_out)
        self.assertFalse(py_wd.exists())
        if node_proc is not None:
            node_out, _ = node_proc.communicate(timeout=8)
            self.assertEqual(node_proc.returncode, 0)
            self.assertIn("idle=never", node_out)
            self.assertFalse(node_wd.exists())
        if sh_proc is not None:
            sh_out, _ = sh_proc.communicate(timeout=8)
            self.assertEqual(sh_proc.returncode, 0)
            self.assertIn("idle=never", sh_out)
            self.assertFalse(sh_wd.exists())

        # Revoked permanent code is rejected on new registration
        st_after_rev, _, raw_after_rev = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": perm_code, "hostname": "late-host"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_after_rev, 403)
        self.assertIn("revoked", json.loads(raw_after_rev.decode("utf-8"))["error"])

        # Revoked old permanent code stays in audit list for 24h after revoked_at (not instantly dropped)
        with self.state.lock:
            self.state.cleanup_expired_codes()
            self.assertIn(perm_code, self.state.join_codes)

        # 5. HTTP /api/admin/code permanent creation & default revoke keeps existing targets online
        st_http_perm, _, raw_http_perm = self._http(
            "/api/admin/code",
            method="POST",
            body=json.dumps({"name": "keep-svc", "permanent": True}).encode("utf-8"),
            headers=admin_hdrs,
        )
        self.assertEqual(st_http_perm, 200)
        http_perm = json.loads(raw_http_perm.decode("utf-8"))
        self.assertTrue(http_perm["permanent"])
        self.assertEqual(http_perm["ttl_minutes"], 0)
        self.assertEqual(http_perm["idle_minutes"], 0)
        self.assertEqual(http_perm["max_uses"], 0)

        st_rkeep, _, raw_rkeep = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": http_perm["code"], "hostname": "keep-host"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_rkeep, 200)
        keep_aid = json.loads(raw_rkeep.decode("utf-8"))["agent_id"]

        rev_keep = self._tool_call("revoke_join_code", {"code": http_perm["code"]})
        self.assertFalse(rev_keep["isError"])
        self.assertEqual(rev_keep["data"]["status"], "revoked")
        # Target remains online when disconnect_targets is not set
        online_ids = {t["agent_id"] for t in self._tool_call("list_targets", {})["data"]["targets"]}
        self.assertIn(keep_aid, online_ids)

        # 6. Partial zero combination: non-expiring + no-idle + max_uses=2
        st_part, _, raw_part = self._http(
            "/api/admin/code",
            method="POST",
            body=json.dumps({"ttl_minutes": 0, "idle_minutes": 0, "max_uses": 2}).encode("utf-8"),
            headers=admin_hdrs,
        )
        self.assertEqual(st_part, 200)
        part_data = json.loads(raw_part.decode("utf-8"))
        self.assertFalse(part_data["permanent"])
        self.assertIsNone(part_data["expires_at"])
        self.assertEqual(part_data["idle_minutes"], 0)
        self.assertEqual(part_data["max_uses"], 2)
        for idx in range(2):
            st_u, _, _ = self._http(
                "/api/agent/register?proto=json",
                method="POST",
                body=json.dumps({"code": part_data["code"], "hostname": f"part-{idx}"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_u, 200)
        st_u3, _, _ = self._http(
            "/api/agent/register?proto=json",
            method="POST",
            body=json.dumps({"code": part_data["code"], "hostname": "part-3"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_u3, 403)

        # 7. Persistence across Hub restarts via codes_file
        codes_path = tmp_parent / "codes.json"
        st_a = hub.HubState(token="t", codes_file=codes_path)
        tmp_c = st_a.create_join_code(name_override="temp-only")["code"]
        perm_c = st_a.create_join_code(name_override="persist-svc", permanent=True)["code"]
        rec, err = st_a.register_agent(
            code=perm_c,
            hostname="host-1",
            explicit_name="",
            os_info="Linux",
            arch="x86_64",
            runtime="python",
            cwd="/",
            user="root",
            remote_ip="127.0.0.1",
            idle_minutes=None,
        )
        self.assertIsNone(err)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.idle_minutes, 0)
        self.assertTrue(codes_path.is_file())

        # Reload into a new HubState (simulates server restart)
        st_b = hub.HubState(token="t", codes_file=codes_path)
        self.assertNotIn(tmp_c, st_b.join_codes)
        self.assertIn(perm_c, st_b.join_codes)
        self.assertEqual(st_b.join_codes[perm_c]["uses"], 1)
        rec2, err2 = st_b.register_agent(
            code=perm_c,
            hostname="host-2",
            explicit_name="",
            os_info="Linux",
            arch="x86_64",
            runtime="python",
            cwd="/",
            user="root",
            remote_ip="127.0.0.1",
            idle_minutes=None,
        )
        self.assertIsNone(err2)
        self.assertIsNotNone(rec2)
        self.assertEqual(rec2.idle_minutes, 0)

        # Revoke persisted permanent code -> stays revoked across restart
        rev_p = st_b.revoke_join_code(perm_c)
        self.assertTrue(rev_p["ok"])
        st_c = hub.HubState(token="t", codes_file=codes_path)
        rec3, err3 = st_c.register_agent(
            code=perm_c,
            hostname="host-3",
            explicit_name="",
            os_info="Linux",
            arch="x86_64",
            runtime="python",
            cwd="/",
            user="root",
            remote_ip="127.0.0.1",
            idle_minutes=None,
        )
        self.assertIsNone(rec3)
        self.assertIn("revoked", err3 or "")

        # Purge inactive removes revoked permanent code from persisted file
        self.assertEqual(st_c.purge_inactive_codes(), 1)
        st_d = hub.HubState(token="t", codes_file=codes_path)
        self.assertNotIn(perm_c, st_d.join_codes)

        # CLI --codes-file arg check & Web Console UI markers
        parsed_cli = hub.parse_args(["--codes-file", str(codes_path)])
        self.assertEqual(parsed_cli.codes_file, str(codes_path))
        st_ui, _, raw_ui = self._http("/")
        self.assertEqual(st_ui, 200)
        ui_html = raw_ui.decode("utf-8")
        self.assertIn("codeTypeToggle", ui_html)
        self.assertIn('data-code-type="permanent"', ui_html)
        self.assertIn("生成长效码", ui_html)
        self.assertIn("无空闲退出", ui_html)
        self.assertIn("disconnect_targets", ui_html)

    def test_windows_join_commands_readonly_and_denylist(self) -> None:
        # 1. Join commands include Windows PowerShell command across create, list, and renew
        created = self._tool_call(
            "create_join_command",
            {"name": "win-srv-01", "ttl_minutes": 10, "idle_minutes": 60},
        )["data"]
        code = created["code"]
        ps_cmd = created["commands"]["powershell"]
        self.assertIn("/join.ps1", ps_cmd)
        self.assertIn(f"-Code '{code}'", ps_cmd)
        self.assertIn("-Name 'win-srv-01'", ps_cmd)
        self.assertIn("-Idle 60", ps_cmd)
        self.assertIn("-ExecutionPolicy Bypass", ps_cmd)

        listed = self._tool_call("list_join_codes", {})["data"]
        item = next(c for c in listed["codes"] if c["code"] == code)
        self.assertEqual(item["commands"]["powershell"], ps_cmd)

        renewed = self._tool_call("renew_join_code", {"code": code, "extend_minutes": 30})["data"]
        self.assertEqual(renewed["commands"]["powershell"], ps_cmd)

        # 2. Windows destructive denylist checks
        win_dangerous = [
            "format C:",
            "Format-Volume -DriveLetter C",
            r"rd /s /q C:\\",
            r'rmdir /s /q "C:\"',
            r"del /f /s /q C:\*",
            r"Remove-Item -Recurse -Force C:\\",
            r"Remove-Item C:\ -Recurse -Force",
            "Stop-Computer -Force",
            "Restart-Computer -Force",
            "shutdown /s /t 0",
            "diskpart",
            "bcdedit /enum",
            "Clear-Disk -Number 0",
        ]
        for bad_cmd in win_dangerous:
            self.assertIsNotNone(hub.validate_command(bad_cmd), msg=f"Expected denylist block for: {bad_cmd}")
        self.assertIsNone(hub.validate_command(r"Remove-Item C:\Temp\cache -Recurse"))

        # 3. Windows PowerShell readonly validator allow/deny matrix
        win_ro_allowed = [
            "echo hi",
            "Write-Output 'hello world'",
            "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10",
            "Get-Service | Where-Object Status -eq Running | Select-Object -First 20",
            r"Get-Content 'C:\logs\app.log' -Tail 50 | Select-String ERROR",
            r"Get-ChildItem C:\Windows\System32 2>$null | Select-Object -First 5",
            "Get-Volume; ipconfig /all",
            "Get-NetTCPConnection -State Listen | Format-Table -AutoSize",
            "sc.exe query Spooler",
            "net start",
            "net user",
            "net localgroup Administrators",
            "route print",
            "arp -a",
            "wmic os get Caption,Version",
            r"reg query HKLM\SOFTWARE\Microsoft\Windows",
            "schtasks /query /fo LIST",
            "fsutil volume diskfree C:",
            "curl.exe -sS http://127.0.0.1/health",
            r"C:\Windows\System32\ipconfig.exe /all",
            "docker ps",
            "kubectl get pods",
        ]
        for cmd in win_ro_allowed:
            self.assertIsNone(
                hub.validate_readonly_command(cmd, target_os="Windows 11"),
                msg=f"Expected Windows readonly allow for: {cmd}",
            )

        win_ro_blocked = [
            r"Remove-Item C:\temp\a.txt",
            r"Set-Content C:\temp\a.txt hello",
            r"sc C:\temp\a.txt hello",
            "sc.exe stop Spooler",
            r"echo a > C:\temp\a.txt",
            "echo $(whoami)",
            "Get-Process | Where-Object { $_.CPU -gt 10 }",
            "[System.IO.File]::WriteAllText('a','b')",
            "& whoami",
            r". C:\script.ps1",
            "iex 'echo hi'",
            "Invoke-Expression 'echo hi'",
            "python -c 'print(1)'",
            "cmd /c dir",
            "powershell -c dir",
            "ipconfig /flushdns",
            "ipconfig /release",
            "route add 0.0.0.0 mask 0.0.0.0 1.2.3.4",
            "arp -d *",
            "net stop Spooler",
            "net user evil pass /add",
            "wmic process call create calc.exe",
            r"reg delete HKCU\Software\Test",
            "schtasks /create /tn test /tr calc",
            "curl.exe -X POST http://127.0.0.1/",
            r"C:\Temp\evil.exe",
            "g`et-process",
            "$x = 1",
        ]
        for cmd in win_ro_blocked:
            self.assertIsNotNone(
                hub.validate_readonly_command(cmd, target_os="Windows 10"),
                msg=f"Expected Windows readonly block for: {cmd}",
            )

        # 4. OS-aware readonly routing on HubState (Windows vs Linux targets side by side)
        ro_state = hub.HubState(token="ro_os_tok", readonly=True)
        win_c = ro_state.create_join_code(name_override="win-ro")["code"]
        lin_c = ro_state.create_join_code(name_override="lin-ro")["code"]
        win_rec, win_err = ro_state.register_agent(
            code=win_c, hostname="WIN-HOST", explicit_name="", os_info="Windows 10.0.26100",
            arch="AMD64", runtime="powershell-5.1", cwd=r"C:\Users\ops", user="ops", remote_ip="127.0.0.1",
        )
        lin_rec, lin_err = ro_state.register_agent(
            code=lin_c, hostname="lin-host", explicit_name="", os_info="Linux 6.1",
            arch="x86_64", runtime="python-3.12", cwd="/app", user="root", remote_ip="127.0.0.1",
        )
        self.assertIsNone(win_err)
        self.assertIsNone(lin_err)
        assert win_rec is not None and lin_rec is not None

        # Linux target rejects Get-Process in readonly mode
        res_lin_ps = hub.call_mcp_tool(ro_state, "exec_cmd", {"target": "lin-ro", "cmd": "Get-Process"}, "http://127.0.0.1")
        self.assertTrue(res_lin_ps["isError"])
        self.assertTrue(json.loads(res_lin_ps["content"][0]["text"]).get("readonly_blocked"))

        # Windows target rejects uname -a in readonly mode
        res_win_uname = hub.call_mcp_tool(ro_state, "exec_cmd", {"target": "win-ro", "cmd": "uname -a"}, "http://127.0.0.1")
        self.assertTrue(res_win_uname["isError"])
        self.assertTrue(json.loads(res_win_uname["content"][0]["text"]).get("readonly_blocked"))

        # Windows target allows Get-Process in readonly mode (dispatches task to agent queue)
        win_box: dict = {}

        def _dispatch_win_ro() -> None:
            win_box["res"] = hub.call_mcp_tool(
                ro_state,
                "exec_cmd",
                {"target": "win-ro", "cmd": "Get-Process | Select-Object -First 3"},
                "http://127.0.0.1",
            )

        t_win = threading.Thread(target=_dispatch_win_ro, daemon=True)
        t_win.start()
        queued_task = win_rec.task_queue.get(timeout=3.0)
        self.assertEqual(queued_task["action"], "exec_cmd")
        ro_state.submit_task_result(win_rec, queued_task["task_id"], {"ok": True, "exit_code": 0, "stdout": "ok\n", "stderr": ""})
        t_win.join(timeout=3.0)
        self.assertFalse(win_box["res"]["isError"])

        # 5. Web Console UI contains Windows join command and OS-aware presets
        st_ui, _, raw_ui = self._http("/")
        self.assertEqual(st_ui, 200)
        ui_html = raw_ui.decode("utf-8")
        self.assertIn("createdPsCmd", ui_html)
        self.assertIn("copyCreatedPsBtn", ui_html)
        self.assertIn("data-copy-ps", ui_html)
        self.assertIn("execPresetChips", ui_html)
        self.assertIn("isWindowsTarget", ui_html)

    def test_windows_powershell_agent_and_join_ps1_e2e(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only PowerShell agent and join.ps1 E2E test")
        ps_bin = shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        if not Path(ps_bin).is_file():
            self.skipTest("powershell.exe not available")

        tmp_parent = Path(tempfile.mkdtemp(prefix="mcp_test_winps_"))
        self.temp_dirs.append(tmp_parent)

        # 1. agent.ps1 register failure preserves ops-agent-* workdir
        fail_workdir = tmp_parent / "ops-agent-psfail"
        fail_workdir.mkdir(parents=True)
        fail_proc = subprocess.run(
            [
                ps_bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(ROOT_DIR / "agents" / "agent.ps1"),
                "-Hub", self.base_url,
                "-Code", "000000",
                "-Workdir", str(fail_workdir),
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("REGISTER_FAILED", fail_proc.stderr)
        self.assertTrue(fail_workdir.exists(), "agent.ps1 should preserve workdir on register failure")

        # 2. agent.ps1 full lifecycle: register, PowerShell exec (UTF-8 Chinese, exit code, timeout), upload/read, disconnect
        c1 = self._tool_call("create_join_command", {"name": "win-ps-svc"})["data"]["code"]
        ok_workdir = tmp_parent / "ops-agent-psok"
        ok_workdir.mkdir(parents=True)
        ps_proc = subprocess.Popen(
            [
                ps_bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(ROOT_DIR / "agents" / "agent.ps1"),
                "-Hub", self.base_url,
                "-Code", c1,
                "-Idle", "5",
                "-Workdir", str(ok_workdir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.spawned_procs.append(ps_proc)

        info = self._wait_for_target("win-ps-svc", timeout_s=12.0)
        self.assertTrue(info["runtime"].startswith("powershell-"))
        self.assertTrue(info["os"].startswith("Windows"))

        # PowerShell cmdlet + Chinese UTF-8 output
        exec_cn = self._tool_call("exec_cmd", {"target": "win-ps-svc", "cmd": "Write-Output '你好Windows_PS_Agent'"})
        self.assertFalse(exec_cn["isError"], msg=exec_cn)
        self.assertIn("你好Windows_PS_Agent", exec_cn["data"]["stdout"])

        # Non-zero exit code preserved
        exec_rc = self._tool_call("exec_cmd", {"target": "win-ps-svc", "cmd": "exit 7"})
        self.assertTrue(exec_rc["isError"])
        self.assertEqual(exec_rc["data"]["exit_code"], 7)

        # Timeout returns 124 and kills process tree
        exec_tmo = self._tool_call(
            "exec_cmd",
            {"target": "win-ps-svc", "cmd": "Start-Sleep -Seconds 15", "timeout_seconds": 1},
        )
        self.assertTrue(exec_tmo["isError"])
        self.assertEqual(exec_tmo["data"]["exit_code"], 124)
        self.assertIn("timed out", exec_tmo["data"].get("error", ""))

        # upload_file + read_file with Chinese content & grep
        win_log = str(tmp_parent / "nested" / "win_app.log")
        up_res = self._tool_call(
            "upload_file",
            {
                "target": "win-ps-svc",
                "remote_path": win_log,
                "content": "INFO 启动成功\nERROR 数据库连接超时\nINFO 重试\nERROR 缓存失效\n",
            },
        )
        self.assertFalse(up_res["isError"], msg=up_res)
        rd_res = self._tool_call(
            "read_file",
            {"target": "win-ps-svc", "path": win_log, "grep": "ERROR", "tail_lines": 1},
        )
        self.assertFalse(rd_res["isError"], msg=rd_res)
        self.assertEqual(rd_res["data"]["returned_lines"], 1)
        self.assertIn("缓存失效", rd_res["data"]["content"])

        # disconnect cleans workdir
        disc_res = self._tool_call("disconnect_target", {"target": "win-ps-svc"})
        self.assertFalse(disc_res["isError"])
        ps_proc.wait(timeout=10)
        self.assertEqual(ps_proc.returncode, 0)
        self.assertFalse(ok_workdir.exists(), "agent.ps1 should clean workdir on shutdown")

        # 3. join.ps1 failure surfaces REGISTER_FAILED log
        st_j, _, join_ps_bytes = self._http("/join.ps1", headers={"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(st_j, 200)
        bad_join = subprocess.run(
            [
                ps_bin, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                f"& ([scriptblock]::Create((irm '{self.base_url}/join.ps1'))) -Code '000000' -Runtime powershell",
            ],
            capture_output=True,
            text=True,
            timeout=25,
        )
        self.assertNotEqual(bad_join.returncode, 0)
        self.assertIn("Failed to register with Hub", bad_join.stderr)
        self.assertIn("REGISTER_FAILED", bad_join.stderr)

        # 4. Exact generated one-liner works when pasted directly into CMD (shell=True -> cmd.exe /c)
        c_cmd = self._tool_call("create_join_command", {"name": "win-cmd-join", "idle_minutes": 5})["data"]
        exact_ps_cmd = c_cmd["commands"]["powershell"]
        join_env = dict(os.environ)
        isolated_temp = tmp_parent / "join_tmp"
        isolated_temp.mkdir(parents=True)
        join_env["TEMP"] = str(isolated_temp)
        join_env["TMP"] = str(isolated_temp)

        cmd_join = subprocess.run(
            exact_ps_cmd,
            shell=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=join_env,
            timeout=30,
        )
        self.assertEqual(cmd_join.returncode, 0, msg=f"stdout={cmd_join.stdout}\nstderr={cmd_join.stderr}")
        self.assertIn("[ops-agent] Connected!", cmd_join.stdout)
        self.assertIn("target=win-cmd-join", cmd_join.stdout)

        joined_info = self._wait_for_target("win-cmd-join", timeout_s=10.0)
        self.assertTrue(joined_info["os"].startswith("Windows"))

        # Run PowerShell command through the background-joined Windows agent
        exec_bg = self._tool_call(
            "exec_cmd",
            {"target": "win-cmd-join", "cmd": "Write-Output '来自CMD一键接入的PowerShell'"},
        )
        self.assertFalse(exec_bg["isError"], msg=exec_bg)
        self.assertIn("来自CMD一键接入的PowerShell", exec_bg["data"]["stdout"])

        # Disconnect and verify delayed Windows cleanup removes ops-agent-* directory
        disc_bg = self._tool_call("disconnect_target", {"target": "win-cmd-join"})
        self.assertFalse(disc_bg["isError"])
        cleanup_deadline = time.time() + 8.0
        while time.time() < cleanup_deadline:
            leftovers = list(isolated_temp.glob("ops-agent-*"))
            if not leftovers:
                break
            time.sleep(0.25)
        self.assertEqual(
            list(isolated_temp.glob("ops-agent-*")),
            [],
            "Background Windows agent should clean up redirected ops-agent-* workdir after disconnect",
        )

        # 4b. Exact generated one-liner also works when pasted directly into PowerShell
        c_ps_paste = self._tool_call("create_join_command", {"name": "win-ps-paste", "idle_minutes": 5})["data"]
        ps_paste_join = subprocess.run(
            [ps_bin, "-NoProfile", "-Command", "-"],
            input=c_ps_paste["commands"]["powershell"] + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=join_env,
            timeout=30,
        )
        self.assertEqual(ps_paste_join.returncode, 0, msg=f"stdout={ps_paste_join.stdout}\nstderr={ps_paste_join.stderr}")
        self.assertIn("[ops-agent] Connected!", ps_paste_join.stdout)
        self.assertIn("target=win-ps-paste", ps_paste_join.stdout)
        self._wait_for_target("win-ps-paste", timeout_s=10.0)
        self._tool_call("disconnect_target", {"target": "win-ps-paste"})
        cleanup_deadline_p = time.time() + 8.0
        while time.time() < cleanup_deadline_p:
            if not list(isolated_temp.glob("ops-agent-*")):
                break
            time.sleep(0.25)
        self.assertEqual(list(isolated_temp.glob("ops-agent-*")), [])

        # 5. join.ps1 forced pure-PowerShell fallback (-Runtime powershell)
        c_ps_fb = self._tool_call("create_join_command", {"name": "win-ps-fallback", "idle_minutes": 5})["data"]["code"]
        fb_join = subprocess.run(
            [
                ps_bin, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                f"& ([scriptblock]::Create((irm '{self.base_url}/join.ps1'))) -Code '{c_ps_fb}' -Runtime powershell",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=join_env,
            timeout=30,
        )
        self.assertEqual(fb_join.returncode, 0, msg=f"stdout={fb_join.stdout}\nstderr={fb_join.stderr}")
        self.assertIn("runner=powershell", fb_join.stdout)
        fb_info = self._wait_for_target("win-ps-fallback", timeout_s=10.0)
        self.assertTrue(fb_info["runtime"].startswith("powershell-"))
        self._tool_call("disconnect_target", {"target": "win-ps-fallback"})
        cleanup_deadline2 = time.time() + 8.0
        while time.time() < cleanup_deadline2:
            if not list(isolated_temp.glob("ops-agent-*")):
                break
            time.sleep(0.25)
        self.assertEqual(list(isolated_temp.glob("ops-agent-*")), [])

        # 6. Native TLS HTTPS with -Insecure on agent.ps1
        cert_dir = tmp_parent / "tls"
        cert_dir.mkdir(parents=True)
        cert_pair = self._generate_self_signed_pem(cert_dir, cn="127.0.0.1")
        if cert_pair is not None:
            cert_path, key_path = cert_pair
            tls_ctx = hub.build_ssl_context(str(cert_path), str(key_path))
            tls_state = hub.HubState(token="win_tls_tok", readonly=False)
            tls_srv = hub.OpsHubServer(("127.0.0.1", 0), tls_state, ssl_context=tls_ctx)
            tls_port = tls_srv.server_address[1]
            tls_url = f"https://127.0.0.1:{tls_port}"
            tls_thread = threading.Thread(target=tls_srv.serve_forever, daemon=True)
            tls_thread.start()
            tls_proc = None
            try:
                tls_code = tls_state.create_join_code(name_override="win-tls-ps")["code"]
                tls_wd = tmp_parent / "ops-agent-pstls"
                tls_wd.mkdir(parents=True)
                tls_proc = subprocess.Popen(
                    [
                        ps_bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(ROOT_DIR / "agents" / "agent.ps1"),
                        "-Hub", tls_url,
                        "-Code", tls_code,
                        "-Idle", "5",
                        "-Workdir", str(tls_wd),
                        "-Insecure",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.spawned_procs.append(tls_proc)
                deadline = time.time() + 12.0
                online = False
                while time.time() < deadline:
                    if any(t["name"] == "win-tls-ps" and t["status"] == "online" for t in tls_state.list_targets()):
                        online = True
                        break
                    time.sleep(0.15)
                self.assertTrue(online, "agent.ps1 -Insecure failed to register over self-signed HTTPS")
                tls_state.disconnect_target("win-tls-ps")
                tls_proc.wait(timeout=10)
                self.assertEqual(tls_proc.returncode, 0)
            finally:
                tls_srv.shutdown()
                tls_srv.server_close()
                tls_thread.join(timeout=3)

    def _spawn_agent(self, script_rel: str, cmd_prefix: list[str], target_name: str) -> str:
        code_info = self._tool_call("create_join_command", {"name": target_name, "ttl_minutes": 10})["data"]
        code = code_info["code"]
        proc = subprocess.Popen(
            [*cmd_prefix, str(ROOT_DIR / script_rel), "--hub", self.base_url, "--code", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(proc)
        target = self._wait_for_target(target_name, timeout_s=10.0)
        return target["agent_id"]

    def test_stream_upload_and_fetch_file_python_agent(self) -> None:
        self._spawn_agent("agents/agent.py", [sys.executable], "py-stream-target")
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-e2e-stream-"))
        self.temp_dirs.append(tmp_dir)

        # 2MB binary payload with null bytes and CRLF sequences
        raw_blob = (os.urandom(65536) + b"\x00\r\n\xff" * 256) * 32
        expected_sha = hashlib.sha256(raw_blob).hexdigest()
        remote_dest = str(tmp_dir / "nested" / "app.bin")

        # 1) One-shot streaming upload via /api/admin/upload_stream
        from urllib.parse import urlencode
        qs = urlencode({"target": "py-stream-target", "remote_path": remote_dest, "filename": "app.bin"})
        status, _, body = self._http(
            f"/api/admin/upload_stream?{qs}",
            method="POST",
            body=raw_blob,
            headers={
                "Authorization": f"Bearer {self.admin_token}",
                "Content-Type": "application/octet-stream",
            },
            timeout=60,
        )
        self.assertEqual(status, 200, body.decode("utf-8", errors="replace"))
        res = json.loads(body.decode("utf-8"))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["bytes_written"], len(raw_blob))
        self.assertEqual(res["sha256"], expected_sha)
        self.assertEqual(Path(remote_dest).read_bytes(), raw_blob)
        # Staged file must be auto-cleaned after transfer
        self.assertEqual(len(self.state.staged_files), 0)

        # 2) Two-step stage_file + push_staged_file (keep_staged=True then False)
        blob2 = os.urandom(128 * 1024)
        sha2 = hashlib.sha256(blob2).hexdigest()
        st_code, _, st_body = self._http(
            "/api/admin/stage_file?filename=pkg.tar.gz",
            method="POST",
            body=blob2,
            headers={
                "Authorization": f"Bearer {self.admin_token}",
                "Content-Type": "application/octet-stream",
            },
            timeout=30,
        )
        self.assertEqual(st_code, 200)
        st_data = json.loads(st_body.decode("utf-8"))
        self.assertTrue(st_data["ok"])
        self.assertEqual(st_data["sha256"], sha2)
        fid = st_data["file_id"]

        dest_a = str(tmp_dir / "copy_a.tar.gz")
        dest_b = str(tmp_dir / "copy_b.tar.gz")
        push_a = self._tool_call(
            "push_staged_file",
            {"file_id": fid, "target": "py-stream-target", "remote_path": dest_a, "keep_staged": True},
        )["data"]
        self.assertTrue(push_a["ok"], push_a)
        self.assertEqual(Path(dest_a).read_bytes(), blob2)
        self.assertIn(fid, self.state.staged_files)

        push_b = self._tool_call(
            "push_staged_file",
            {"file_id": fid, "target": "py-stream-target", "remote_path": dest_b, "keep_staged": False},
        )["data"]
        self.assertTrue(push_b["ok"], push_b)
        self.assertEqual(Path(dest_b).read_bytes(), blob2)
        self.assertNotIn(fid, self.state.staged_files)

    def test_stream_upload_and_fetch_file_node_agent(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node runtime not installed")
        self._spawn_agent("agents/agent.mjs", ["node"], "node-stream-target")
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-e2e-nodestream-"))
        self.temp_dirs.append(tmp_dir)

        raw_blob = os.urandom(1024 * 1024)
        expected_sha = hashlib.sha256(raw_blob).hexdigest()
        remote_dest = str(tmp_dir / "node_out" / "bundle.bin")

        from urllib.parse import urlencode
        qs = urlencode({"target": "node-stream-target", "remote_path": remote_dest})
        status, _, body = self._http(
            f"/api/admin/upload_stream?{qs}",
            method="POST",
            body=raw_blob,
            headers={
                "Authorization": f"Bearer {self.admin_token}",
                "Content-Type": "application/octet-stream",
            },
            timeout=60,
        )
        self.assertEqual(status, 200, body.decode("utf-8", errors="replace"))
        res = json.loads(body.decode("utf-8"))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["bytes_written"], len(raw_blob))
        self.assertEqual(res["sha256"], expected_sha)
        self.assertEqual(Path(remote_dest).read_bytes(), raw_blob)

    def test_stdio_bridge_upload_local_file_e2e(self) -> None:
        self._spawn_agent("agents/agent.py", [sys.executable], "bridge-upload-target")
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-e2e-bridge-up-"))
        self.temp_dirs.append(tmp_dir)

        local_src = tmp_dir / "local_payload.bin"
        remote_dst = tmp_dir / "remote_payload.bin"
        blob = os.urandom(512 * 1024) + b"END_MARKER"
        local_src.write_bytes(blob)
        expected_sha = hashlib.sha256(blob).hexdigest()

        req_ok = {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "upload_local_file",
                "arguments": {
                    "target": "bridge-upload-target",
                    "local_path": str(local_src),
                    "remote_path": str(remote_dst),
                },
            },
        }
        req_missing = {
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": {
                "name": "upload_local_file",
                "arguments": {
                    "target": "bridge-upload-target",
                    "local_path": str(tmp_dir / "does_not_exist.bin"),
                    "remote_path": str(remote_dst),
                },
            },
        }
        stdin_text = json.dumps(req_ok) + "\n" + json.dumps(req_missing) + "\n"
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT_DIR / "mcp_stdio_bridge.py"),
                "--url",
                f"{self.base_url}/mcp",
                "--token",
                self.admin_token,
            ],
            input=stdin_text,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2, proc.stdout)

        resp1 = json.loads(lines[0])
        self.assertEqual(resp1["id"], 42)
        self.assertFalse(resp1["result"]["isError"], resp1)
        payload1 = json.loads(resp1["result"]["content"][0]["text"])
        self.assertTrue(payload1["ok"])
        self.assertEqual(payload1["sha256"], expected_sha)
        self.assertEqual(remote_dst.read_bytes(), blob)

        resp2 = json.loads(lines[1])
        self.assertEqual(resp2["id"], 43)
        self.assertTrue(resp2["result"]["isError"])
        payload2 = json.loads(resp2["result"]["content"][0]["text"])
        self.assertIn("local file not found", payload2["error"])

    def test_stream_upload_readonly_blocked_and_line_protocol(self) -> None:
        self.state.set_mode(readonly=True)
        st_code, _, st_body = self._http(
            "/api/admin/stage_file?filename=test.bin",
            method="POST",
            body=b"hello",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(st_code, 400)
        self.assertTrue(json.loads(st_body.decode("utf-8")).get("readonly_blocked"))

        up_code, _, up_body = self._http(
            "/api/admin/upload_stream?target=any&remote_path=/tmp/x",
            method="POST",
            body=b"hello",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(up_code, 400)
        self.assertTrue(json.loads(up_body.decode("utf-8")).get("readonly_blocked"))

        # Verify line protocol formatting for agent.sh fetch_file
        line_str = hub._format_task_line({
            "task_id": "t_123",
            "action": "fetch_file",
            "file_id": "stg_abc",
            "download_token": "tok_xyz",
            "remote_path": "/tmp/a b.bin",
            "sha256": "deadbeef",
            "size_bytes": 12345,
            "chmod": "0644",
            "timeout_seconds": 180,
        })
        self.assertIn("ACTION=fetch_file\n", line_str)
        self.assertIn("FILE_ID=stg_abc\n", line_str)
        self.assertIn("DOWNLOAD_TOKEN=tok_xyz\n", line_str)
        self.assertIn("SHA256=deadbeef\n", line_str)
        self.assertIn("SIZE_BYTES=12345\n", line_str)
        self.assertIn("CHMOD=0644\n", line_str)
        self.assertIn("TIMEOUT=180\n", line_str)

        # Verify line protocol formatting for agent.sh push_file
        push_line_str = hub._format_task_line({
            "task_id": "t_456",
            "action": "push_file",
            "grant_id": "upg_abc",
            "upload_token": "tok_up",
            "remote_path": "/var/log/app.log",
            "max_bytes": 10485760,
            "timeout_seconds": 150,
        })
        self.assertIn("ACTION=push_file\n", push_line_str)
        self.assertIn("GRANT_ID=upg_abc\n", push_line_str)
        self.assertIn("UPLOAD_TOKEN=tok_up\n", push_line_str)
        self.assertIn("MAX_BYTES=10485760\n", push_line_str)
        self.assertIn("TIMEOUT=150\n", push_line_str)

        # Direct HTTP MCP call to download_remote_file returns guidance error
        dl_direct = self._tool_call(
            "download_remote_file",
            {"target": "any", "remote_path": "/tmp/x"},
        )
        self.assertTrue(dl_direct["isError"])
        self.assertIn("mcp_stdio_bridge.py", dl_direct["data"]["error"])

    def _run_bridge_requests(
        self,
        requests: list[dict],
        extra_args: list[str] | None = None,
        timeout: int = 60,
    ) -> list[dict]:
        stdin_text = "".join(json.dumps(req, ensure_ascii=False) + "\n" for req in requests)
        cmd = [
            sys.executable,
            str(ROOT_DIR / "mcp_stdio_bridge.py"),
            "--url",
            f"{self.base_url}/mcp",
            "--token",
            self.admin_token,
        ]
        if extra_args:
            cmd.extend(extra_args)
        proc = subprocess.run(
            cmd,
            input=stdin_text.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        decoded = proc.stdout.decode("utf-8")
        return [json.loads(ln) for ln in decoded.strip().splitlines() if ln.strip()]

    def test_stdio_bridge_context_optimizations_e2e(self) -> None:
        self._spawn_agent("agents/agent.py", [sys.executable], "bridge-opt-target")
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-e2e-bridge-opt-"))
        self.temp_dirs.append(tmp_dir)
        out_dir = tmp_dir / "spilled"

        # Prepare remote files:
        # 1) small file containing literal ANSI escape sequences (must NOT be stripped by read_file)
        ansi_file = tmp_dir / "ansi_code.py"
        ansi_content = 'COLOR = "\\x1b[31mRED\\x1b[0m"\nRAW_ESC = "\x1b[32mGREEN\x1b[0m"\n'
        ansi_file.write_text(ansi_content, encoding="utf-8", newline="\n")

        # 2) big multi-line log file (>20KB) to trigger read_file auto-spill
        big_log = tmp_dir / "big_app.log"
        big_log_lines = [f"2026-12-11 INFO line={i:04d} payload={'x' * 80}" for i in range(1, 261)]
        big_log.write_text("\n".join(big_log_lines) + "\n", encoding="utf-8")

        # 3) helper python script for exec_cmd to emit ANSI + CRLF + CR progress bar, big multiline, and giant single-line
        emit_script = tmp_dir / "emit.py"
        emit_script.write_text(
            "import sys\n"
            "mode = sys.argv[1]\n"
            "if mode == 'noise':\n"
            "    sys.stdout.write('\\x1b[32mOK\\x1b[0m\\r\\nstep 10%\\rstep 50%\\rstep 100% done\\r\\n')\n"
            "    sys.stderr.write('\\x1b[33mwarn msg\\x1b[0m\\n')\n"
            "elif mode == 'big':\n"
            "    for i in range(1, 221):\n"
            "        sys.stdout.write(f'OUT_LINE_{i:04d} ' + ('A' * 70) + '\\n')\n"
            "elif mode == 'singleline':\n"
            "    sys.stdout.write('START_' + ('Z' * 12000) + '_END')\n",
            encoding="utf-8",
        )

        py_exe = sys.executable.replace("\\", "/")
        emit_path = str(emit_script).replace("\\", "/")
        cmd_noise = f'"{py_exe}" "{emit_path}" noise' if os.name != "nt" else f'& "{sys.executable}" "{emit_script}" noise'
        cmd_big = f'"{py_exe}" "{emit_path}" big' if os.name != "nt" else f'& "{sys.executable}" "{emit_script}" big'
        cmd_single = f'"{py_exe}" "{emit_path}" singleline' if os.name != "nt" else f'& "{sys.executable}" "{emit_script}" singleline'

        resps = self._run_bridge_requests(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_targets", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "exec_cmd", "arguments": {"target": "bridge-opt-target", "cmd": cmd_noise}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "exec_cmd", "arguments": {"target": "bridge-opt-target", "cmd": cmd_big}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "exec_cmd", "arguments": {"target": "bridge-opt-target", "cmd": cmd_single}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read_file", "arguments": {"target": "bridge-opt-target", "path": str(ansi_file)}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "read_file", "arguments": {"target": "bridge-opt-target", "path": str(big_log), "tail_lines": 500}}},
            ],
            extra_args=["--output-dir", str(out_dir)],
        )
        by_id = {r["id"]: r for r in resps}

        # 1) initialize instructions updated
        self.assertIn("download_remote_file", by_id[1]["result"]["instructions"])

        # 2) tools/list hides push_staged_file by default, keeps download_remote_file and profile tools
        tool_names = [t["name"] for t in by_id[2]["result"]["tools"]]
        self.assertNotIn("push_staged_file", tool_names)
        self.assertIn("download_remote_file", tool_names)
        self.assertIn("patch_file", tool_names)
        self.assertIn("rename_target", tool_names)
        self.assertIn("upload_local_file", tool_names)
        self.assertIn("get_target_profile", tool_names)
        self.assertIn("upsert_target_profile", tool_names)
        self.assertIn("delete_target_profile", tool_names)
        self.assertEqual(len(tool_names), 17)

        # 3) list_targets returns compact plain text summary without noisy timestamp/internal fields
        lt_text = by_id[3]["result"]["content"][0]["text"]
        self.assertTrue(lt_text.startswith("[targets count=1 readonly=false]"), lt_text)
        self.assertIn("bridge-opt-target | online", lt_text)
        self.assertNotIn("idle_expires_at", lt_text)
        self.assertNotIn("last_seen_seconds_ago", lt_text)

        # 4) exec_cmd unescaped plain text + ANSI stripped + CRLF preserved + CR progress collapsed
        noise_text = by_id[4]["result"]["content"][0]["text"]
        self.assertTrue(noise_text.startswith("[exec_cmd target=bridge-opt-target ok=true exit=0]"))
        self.assertNotIn("\x1b[", noise_text)
        self.assertIn("OK\n", noise_text)
        self.assertIn("step 100% done", noise_text)
        self.assertNotIn("step 10%", noise_text)
        self.assertIn("--- stderr ---\nwarn msg", noise_text)

        # 5) exec_cmd big multiline output auto-spills to disk with head+tail summary
        big_text = by_id[5]["result"]["content"][0]["text"]
        self.assertIn("spilled=true", big_text)
        self.assertIn("OUT_LINE_0001", big_text)
        self.assertIn("OUT_LINE_0220", big_text)
        self.assertNotIn("OUT_LINE_0100", big_text)
        m_big = re.search(r"saved_to=([^\]]+)\]", big_text)
        self.assertIsNotNone(m_big, big_text)
        spilled_big_path = Path(m_big.group(1))
        self.assertTrue(spilled_big_path.is_file())
        spilled_big_content = spilled_big_path.read_text(encoding="utf-8")
        self.assertIn("OUT_LINE_0100", spilled_big_content)
        self.assertIn("OUT_LINE_0220", spilled_big_content)

        # 6) exec_cmd giant single-line output is strictly bounded in context and fully spilled
        single_text = by_id[6]["result"]["content"][0]["text"]
        self.assertIn("spilled=true", single_text)
        self.assertLess(len(single_text), 4000)
        self.assertIn("START_", single_text)
        self.assertIn("_END", single_text)
        m_single = re.search(r"saved_to=([^\]]+)\]", single_text)
        self.assertIsNotNone(m_single, single_text)
        self.assertEqual(len(Path(m_single.group(1)).read_text(encoding="utf-8")), 6 + 12000 + 4)

        # 7) read_file unescapes JSON to plain text WITHOUT stripping literal ANSI escape bytes
        rf_ansi_text = by_id[7]["result"]["content"][0]["text"]
        self.assertTrue(rf_ansi_text.startswith("[read_file target=bridge-opt-target "))
        self.assertIn("\x1b[32mGREEN\x1b[0m", rf_ansi_text)

        # 8) read_file oversized content auto-spills to disk
        rf_big_text = by_id[8]["result"]["content"][0]["text"]
        self.assertIn("spilled=true", rf_big_text)
        self.assertIn("line=0001", rf_big_text)
        self.assertIn("line=0260", rf_big_text)
        self.assertNotIn("line=0120", rf_big_text)
        m_rf = re.search(r"saved_to=([^\]]+)\]", rf_big_text)
        self.assertIsNotNone(m_rf, rf_big_text)
        self.assertIn("line=0120", Path(m_rf.group(1)).read_text(encoding="utf-8"))

        # 9) --all-tools exposes push_staged_file; --raw restores raw Hub indented JSON
        raw_resps = self._run_bridge_requests(
            [
                {"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "read_file", "arguments": {"target": "bridge-opt-target", "path": str(ansi_file)}}},
            ],
            extra_args=["--all-tools", "--raw"],
        )
        raw_by_id = {r["id"]: r for r in raw_resps}
        self.assertEqual(len(raw_by_id[10]["result"]["tools"]), 18)
        self.assertIn("push_staged_file", [t["name"] for t in raw_by_id[10]["result"]["tools"]])
        raw_rf = json.loads(raw_by_id[11]["result"]["content"][0]["text"])
        self.assertTrue(raw_rf["ok"])
        self.assertEqual(raw_rf["content"], ansi_content)

    def test_download_remote_file_e2e_and_readonly_allowed(self) -> None:
        self._spawn_agent("agents/agent.py", [sys.executable], "dl-py-target")
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-e2e-dl-"))
        self.temp_dirs.append(tmp_dir)
        dl_dir = tmp_dir / "auto-downloads"

        # Binary + UTF-8 remote source file (512KB)
        remote_src = tmp_dir / "remote_dump.bin"
        blob = os.urandom(512 * 1024) + b"\x00BINARY_END_OK"
        remote_src.write_bytes(blob)
        expected_sha = hashlib.sha256(blob).hexdigest()

        # Enable READONLY mode: download_remote_file MUST still succeed!
        self.state.set_mode(readonly=True)
        local_explicit = tmp_dir / "pulled_explicit.bin"
        existing_dir = tmp_dir / "dir-dest"
        existing_dir.mkdir(parents=True, exist_ok=True)

        resps = self._run_bridge_requests(
            [
                # 1) explicit local_path download in readonly mode
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "download_remote_file",
                        "arguments": {
                            "target": "dl-py-target",
                            "remote_path": str(remote_src),
                            "local_path": str(local_explicit),
                        },
                    },
                },
                # 2) overwrite=False protection when file already exists
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "download_remote_file",
                        "arguments": {
                            "target": "dl-py-target",
                            "remote_path": str(remote_src),
                            "local_path": str(local_explicit),
                        },
                    },
                },
                # 3) overwrite=True succeeds
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "download_remote_file",
                        "arguments": {
                            "target": "dl-py-target",
                            "remote_path": str(remote_src),
                            "local_path": str(local_explicit),
                            "overwrite": True,
                        },
                    },
                },
                # 4) omit local_path -> auto-save into --download-dir
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "download_remote_file",
                        "arguments": {
                            "target": "dl-py-target",
                            "remote_path": str(remote_src),
                        },
                    },
                },
                # 5) local_path is an existing directory -> append remote basename
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "download_remote_file",
                        "arguments": {
                            "target": "dl-py-target",
                            "remote_path": str(remote_src),
                            "local_path": str(existing_dir),
                        },
                    },
                },
                # 6) missing remote file returns clean error
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "download_remote_file",
                        "arguments": {
                            "target": "dl-py-target",
                            "remote_path": str(tmp_dir / "no_such_file.bin"),
                            "local_path": str(tmp_dir / "never_created.bin"),
                        },
                    },
                },
            ],
            extra_args=["--download-dir", str(dl_dir)],
        )
        by_id = {r["id"]: r for r in resps}

        # Check 1
        self.assertFalse(by_id[1]["result"]["isError"], by_id[1])
        d1 = json.loads(by_id[1]["result"]["content"][0]["text"])
        self.assertTrue(d1["ok"])
        self.assertEqual(d1["bytes_downloaded"], len(blob))
        self.assertEqual(d1["sha256"], expected_sha)
        self.assertEqual(local_explicit.read_bytes(), blob)

        # Check 2 (overwrite protection)
        self.assertTrue(by_id[2]["result"]["isError"])
        d2 = json.loads(by_id[2]["result"]["content"][0]["text"])
        self.assertIn("already exists", d2["error"])

        # Check 3 (overwrite=True)
        self.assertFalse(by_id[3]["result"]["isError"], by_id[3])
        d3 = json.loads(by_id[3]["result"]["content"][0]["text"])
        self.assertEqual(d3["sha256"], expected_sha)

        # Check 4 (auto-save in download_dir)
        self.assertFalse(by_id[4]["result"]["isError"], by_id[4])
        d4 = json.loads(by_id[4]["result"]["content"][0]["text"])
        auto_saved = Path(d4["local_path"])
        self.assertEqual(auto_saved.parent.resolve(), dl_dir.resolve())
        self.assertEqual(auto_saved.read_bytes(), blob)

        # Check 5 (directory target)
        self.assertFalse(by_id[5]["result"]["isError"], by_id[5])
        d5 = json.loads(by_id[5]["result"]["content"][0]["text"])
        self.assertEqual(Path(d5["local_path"]).resolve(), (existing_dir / "remote_dump.bin").resolve())
        self.assertEqual((existing_dir / "remote_dump.bin").read_bytes(), blob)

        # Check 6 (missing remote file)
        self.assertTrue(by_id[6]["result"]["isError"])
        self.assertFalse((tmp_dir / "never_created.bin").exists())

        # Verify Hub staging dir has no leaked files after downloads
        self.assertEqual(len(self.state.staged_files), 0)
        self.assertEqual(len(self.state.upload_grants), 0)

        # Also test Node agent push_file if node is available
        node_bin = shutil.which("node")
        if node_bin:
            self._spawn_agent("agents/agent.mjs", [node_bin], "dl-node-target")
            node_out = tmp_dir / "from_node.bin"
            node_resps = self._run_bridge_requests(
                [{
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {
                        "name": "download_remote_file",
                        "arguments": {
                            "target": "dl-node-target",
                            "remote_path": str(remote_src),
                            "local_path": str(node_out),
                        },
                    },
                }]
            )
            self.assertFalse(node_resps[0]["result"]["isError"], node_resps[0])
            self.assertEqual(node_out.read_bytes(), blob)

        # Also test PowerShell agent (fetch_file + push_file) on Windows if powershell is available
        if os.name == "nt":
            ps_bin = shutil.which("powershell") or shutil.which("pwsh")
            if ps_bin:
                self.state.set_mode(readonly=False)
                ps_code = self._tool_call("create_join_command", {"name": "dl-ps-target", "ttl_minutes": 10})["data"]["code"]
                ps_proc = subprocess.Popen(
                    [
                        ps_bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(ROOT_DIR / "agents" / "agent.ps1"),
                        "-Hub", self.base_url,
                        "-Code", ps_code,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.spawned_procs.append(ps_proc)
                self._wait_for_target("dl-ps-target", timeout_s=15.0)
                ps_uploaded = tmp_dir / "ps_uploaded.bin"
                ps_downloaded = tmp_dir / "ps_downloaded.bin"
                ps_resps = self._run_bridge_requests(
                    [
                        {
                            "jsonrpc": "2.0",
                            "id": 31,
                            "method": "tools/call",
                            "params": {
                                "name": "upload_local_file",
                                "arguments": {
                                    "target": "dl-ps-target",
                                    "local_path": str(remote_src),
                                    "remote_path": str(ps_uploaded),
                                },
                            },
                        },
                        {
                            "jsonrpc": "2.0",
                            "id": 32,
                            "method": "tools/call",
                            "params": {
                                "name": "download_remote_file",
                                "arguments": {
                                    "target": "dl-ps-target",
                                    "remote_path": str(ps_uploaded),
                                    "local_path": str(ps_downloaded),
                                },
                            },
                        },
                    ],
                    timeout=90,
                )
                self.assertFalse(ps_resps[0]["result"]["isError"], ps_resps[0])
                self.assertEqual(ps_uploaded.read_bytes(), blob)
                self.assertFalse(ps_resps[1]["result"]["isError"], ps_resps[1])
                self.assertEqual(ps_downloaded.read_bytes(), blob)

        # Also test POSIX sh agent push_file if sh is available
        sh_bin = self._find_posix_sh()
        if sh_bin:
            self.state.set_mode(readonly=True)
            sh_code = self._tool_call("create_join_command", {"name": "dl-sh-target", "ttl_minutes": 10})["data"]["code"]
            sh_dir_posix = self._to_posix_path(Path(sh_bin).parent)
            sh_proc = subprocess.Popen(
                [
                    sh_bin,
                    "-c",
                    'export PATH="$1:/usr/bin:/bin:$PATH"; shift; exec "$@"',
                    "sh",
                    sh_dir_posix,
                    sh_bin,
                    self._to_posix_path(ROOT_DIR / "agents" / "agent.sh"),
                    "--hub",
                    self.base_url,
                    "--code",
                    sh_code,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.spawned_procs.append(sh_proc)
            self._wait_for_target("dl-sh-target", timeout_s=15.0)
            sh_out = tmp_dir / "from_sh.bin"
            sh_resps = self._run_bridge_requests(
                [{
                    "jsonrpc": "2.0",
                    "id": 41,
                    "method": "tools/call",
                    "params": {
                        "name": "download_remote_file",
                        "arguments": {
                            "target": "dl-sh-target",
                            "remote_path": self._to_posix_path(remote_src),
                            "local_path": str(sh_out),
                        },
                    },
                }],
                timeout=60,
            )
            self.assertFalse(sh_resps[0]["result"]["isError"], sh_resps[0])
            self.assertEqual(sh_out.read_bytes(), blob)

    def test_target_rename_ip_resolution_and_alias_persistence(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-e2e-rename-"))
        self.temp_dirs.append(tmp_dir)
        codes_path = tmp_dir / ".join_codes.json"

        # 1) Unit/state-level verification with persistence file (restart-safe alias memory + IP resolution)
        st1 = hub.HubState(token="t", readonly=True, codes_file=codes_path)
        c1 = st1.create_join_code(permanent=True)["code"]
        ag1, err1 = st1.register_agent(
            code=c1,
            hostname="iZ7xvg0jm81z4yqw6lekppZ",
            explicit_name="",
            os_info="Linux 5.10",
            arch="x86_64",
            runtime="posix-sh",
            cwd="/root",
            user="root",
            remote_ip="8.166.135.122",
        )
        self.assertIsNone(err1)
        assert ag1 is not None
        self.assertEqual(ag1.name, "iZ7xvg0jm81z4yqw6lekppZ")

        # Resolve by unique remote IP (and IPv4-mapped IPv6 form)
        hit, err = st1.resolve_target("8.166.135.122")
        self.assertIsNone(err)
        self.assertEqual(hit.agent_id, ag1.agent_id)
        hit_v6, err_v6 = st1.resolve_target("::ffff:8.166.135.122")
        self.assertIsNone(err_v6)
        self.assertEqual(hit_v6.agent_id, ag1.agent_id)

        # Second host sharing the same NAT IP causes ambiguous IP error (never guesses)
        ag2, err2 = st1.register_agent(
            code=c1,
            hostname="iZsecondhost000000000Z",
            explicit_name="",
            os_info="Linux 5.10",
            arch="x86_64",
            runtime="python-3.12",
            cwd="/root",
            user="root",
            remote_ip="8.166.135.122",
        )
        self.assertIsNone(err2)
        assert ag2 is not None
        amb_hit, amb_err = st1.resolve_target("8.166.135.122")
        self.assertIsNone(amb_hit)
        self.assertIn("multiple online targets share IP", amb_err or "")
        self.assertIn("iZ7xvg0jm81z4yqw6lekppZ", amb_err or "")
        self.assertIn("iZsecondhost000000000Z", amb_err or "")

        # Rename online target in readonly mode (must succeed and persist hostname -> alias)
        ren = st1.rename_target(ag1.agent_id, "ali-prod", remember=True)
        self.assertTrue(ren["ok"], ren)
        self.assertEqual(ren["old_name"], "iZ7xvg0jm81z4yqw6lekppZ")
        self.assertEqual(ren["name"], "ali-prod")
        self.assertTrue(ren["alias_remembered"])

        # Conflict check: renaming ag2 to an already-online name is rejected
        dup = st1.rename_target(ag2.agent_id, "ali-prod")
        self.assertFalse(dup["ok"])
        self.assertIn("already in use", dup["error"])

        # Simulate Hub restart loading the same codes_file: reconnecting host auto-gets 'ali-prod'
        st2 = hub.HubState(token="t", readonly=True, codes_file=codes_path)
        ag_rejoined, err_re = st2.register_agent(
            code=c1,
            hostname="iZ7xvg0jm81z4yqw6lekppZ",
            explicit_name="",
            os_info="Linux 5.10",
            arch="x86_64",
            runtime="posix-sh",
            cwd="/root",
            user="root",
            remote_ip="8.166.135.122",
        )
        self.assertIsNone(err_re)
        assert ag_rejoined is not None
        self.assertEqual(ag_rejoined.name, "ali-prod")

        # Explicit --name still takes precedence over remembered alias
        ag_explicit, err_ex = st2.register_agent(
            code=c1,
            hostname="iZ7xvg0jm81z4yqw6lekppZ",
            explicit_name="ali-temp",
            os_info="Linux 5.10",
            arch="x86_64",
            runtime="posix-sh",
            cwd="/root",
            user="root",
            remote_ip="8.166.135.122",
        )
        self.assertIsNone(err_ex)
        assert ag_explicit is not None
        self.assertEqual(ag_explicit.name, "ali-temp")

        # 2) Live HTTP + MCP E2E on running Hub with real agent
        self.state.set_mode(readonly=True)
        agent_id = self._spawn_agent("agents/agent.py", [sys.executable], "iZlongcloudhostname123Z")

        # Rename via MCP tool while in readonly mode
        mcp_ren = self._tool_call(
            "rename_target",
            {"target": "iZlongcloudhostname123Z", "new_name": "ecs-gz-1"},
        )
        self.assertFalse(mcp_ren["isError"], mcp_ren)
        self.assertEqual(mcp_ren["data"]["name"], "ecs-gz-1")
        self.assertEqual(mcp_ren["data"]["agent_id"], agent_id)

        # Immediately usable under the new name without reconnecting
        exec_after = self._tool_call("exec_cmd", {"target": "ecs-gz-1", "cmd": "echo renamed_ok"})
        self.assertFalse(exec_after["isError"], exec_after)
        self.assertIn("renamed_ok", exec_after["data"]["stdout"])

        # Rename again via Web Admin API endpoint
        api_st, _, api_body = self._http(
            "/api/admin/targets/rename",
            method="POST",
            body=json.dumps({"target": "ecs-gz-1", "new_name": "ecs-gz-main"}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.admin_token}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(api_st, 200, api_body)
        self.assertEqual(json.loads(api_body.decode("utf-8"))["name"], "ecs-gz-main")

        # Verify Web Console UI includes inline rename button & handler
        ui_st, _, ui_body = self._http("/")
        self.assertEqual(ui_st, 200)
        ui_html = ui_body.decode("utf-8")
        self.assertIn("data-rename-target", ui_html)
        self.assertIn("/api/admin/targets/rename", ui_html)

    def test_target_profile_freeform_guard_persistence_and_audit_logs(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-e2e-profile-"))
        self.temp_dirs.append(tmp_dir)
        profiles_path = tmp_dir / ".target_profiles.json"

        # 1) Persistence + free-form deep-merge + K8s pod host_key stability across restarts
        st1 = hub.HubState(token="t", readonly=True, profiles_file=profiles_path)
        c1 = st1.create_join_code(permanent=True)["code"]
        ag_pod1, err1 = st1.register_agent(
            code=c1,
            hostname="order-svc-6d8f9c7b5-abc12",
            explicit_name="",
            os_info="Linux 5.15",
            arch="x86_64",
            runtime="python-3.12",
            cwd="/www/wwwroot/order-svc",
            user="root",
            remote_ip="10.0.0.8",
        )
        self.assertIsNone(err1)
        assert ag_pod1 is not None

        # Arbitrary free-form keys (no fixed schema)
        up1 = st1.upsert_target_profile(
            target=ag_pod1.name,
            data={
                "panel": "baota",
                "注意事项": ["严禁手动 kill + nohup 启动，必须走宝塔 Java 项目管理重启"],
                "projects": {
                    "order-api": {
                        "dir": "/www/wwwroot/order-svc",
                        "deps": ["jdk17", "redis", "mysql8"],
                    },
                    "legacy-job": {"dir": "/opt/legacy"},
                },
                "custom_flag": True,
            },
        )
        self.assertTrue(up1["ok"], up1)
        self.assertEqual(up1["host_key"], "order-svc")

        # Deep-merge update: add nested field & delete custom_flag via null
        up2 = st1.upsert_target_profile(
            target="order-svc",
            data={
                "projects": {
                    "order-api": {"restart_hint": "宝塔面板 -> 网站 -> Java项目 -> order-api -> 重启"},
                },
                "custom_flag": None,
            },
            mode="merge",
        )
        self.assertTrue(up2["ok"], up2)
        self.assertNotIn("custom_flag", up2["data"])
        self.assertEqual(up2["data"]["projects"]["order-api"]["dir"], "/www/wwwroot/order-svc")
        self.assertIn("宝塔面板", up2["data"]["projects"]["order-api"]["restart_hint"])

        # Delete nested key via dot path
        del_sub = st1.delete_target_profile("order-svc", keys=["projects.legacy-job"])
        self.assertTrue(del_sub["ok"], del_sub)
        self.assertIn("projects.legacy-job", del_sub["removed_keys"])
        self.assertNotIn("legacy-job", del_sub["data"]["projects"])

        # Simulate Hub restart & new K8s Pod suffix -> auto-resolves same persisted profile
        st2 = hub.HubState(token="t", readonly=True, profiles_file=profiles_path)
        c2 = st2.create_join_code(permanent=True)["code"]
        ag_pod2, err2 = st2.register_agent(
            code=c2,
            hostname="order-svc-9f1a2b3c4-xyz99",
            explicit_name="",
            os_info="Linux 5.15",
            arch="x86_64",
            runtime="python-3.12",
            cwd="/www/wwwroot/order-svc",
            user="root",
            remote_ip="10.0.0.9",
        )
        self.assertIsNone(err2)
        assert ag_pod2 is not None
        targets_after_restart = st2.list_targets()
        self.assertEqual(len(targets_after_restart), 1)
        self.assertTrue(targets_after_restart[0]["has_profile"])
        self.assertEqual(targets_after_restart[0]["profile_key"], "order-svc")
        self.assertIn("baota", targets_after_restart[0]["profile_summary"])

        # 2) Live MCP E2E: readonly profile write, profile guard on new session, and audit logs
        agent_id = self._spawn_agent("agents/agent.py", [sys.executable], "bt-prod-host")

        # Initialize MCP session A
        st_init_a, hdrs_a, init_a = self._mcp_call(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
        )
        self.assertEqual(st_init_a, 200)
        sid_a = hdrs_a.get("Mcp-Session-Id") or hdrs_a.get("mcp-session-id") or ""
        self.assertTrue(sid_a)
        self.assertIn("upsert_target_profile", init_a["result"]["instructions"])

        # Before profile exists, first exec_cmd succeeds and returns profile_hint; second exec_cmd in same session omits duplicate hint
        first_exec = self._tool_call(
            "exec_cmd",
            {"target": "bt-prod-host", "cmd": "echo probe_env_ok"},
            session_id=sid_a,
        )
        self.assertFalse(first_exec["isError"], first_exec)
        self.assertIn("probe_env_ok", first_exec["data"]["stdout"])
        self.assertIn("upsert_target_profile", first_exec["data"].get("profile_hint", ""))

        second_exec = self._tool_call(
            "exec_cmd",
            {"target": "bt-prod-host", "cmd": "echo probe_second_ok"},
            session_id=sid_a,
        )
        self.assertFalse(second_exec["isError"], second_exec)
        self.assertNotIn("profile_hint", second_exec["data"])

        # Switch to readonly mode and save free-form profile (must be allowed in readonly mode)
        self.state.set_mode(readonly=True)
        save_prof = self._tool_call(
            "upsert_target_profile",
            {
                "target": "bt-prod-host",
                "data": {
                    "panel": "宝塔面板",
                    "java_app": {"dir": "/www/wwwroot/demo", "restart": "通过宝塔 Java 项目管理重启"},
                    "warnings": ["禁止直接 kill 后手动 java -jar 启动"],
                },
            },
            session_id=sid_a,
        )
        self.assertFalse(save_prof["isError"], save_prof)
        self.assertTrue(save_prof["data"]["exists"])

        # list_targets surfaces has_profile & profile_summary
        lt_res = self._tool_call("list_targets", {}, session_id=sid_a)
        self.assertFalse(lt_res["isError"])
        t_entry = next(t for t in lt_res["data"]["targets"] if t["agent_id"] == agent_id)
        self.assertTrue(t_entry["has_profile"])
        self.assertIn("宝塔面板", t_entry["profile_summary"])
        self.assertGreaterEqual(t_entry["log_count"], 2)

        # Switch back to readwrite mode and start a fresh MCP session B (has NOT read profile yet)
        self.state.set_mode(readonly=False)
        st_init_b, hdrs_b, _ = self._mcp_call(
            {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
        )
        self.assertEqual(st_init_b, 200)
        sid_b = hdrs_b.get("Mcp-Session-Id") or hdrs_b.get("mcp-session-id") or ""
        self.assertTrue(sid_b)
        self.assertNotEqual(sid_a, sid_b)

        # Read-only command in session B is allowed without blocking
        ro_b = self._tool_call(
            "exec_cmd",
            {"target": "bt-prod-host", "cmd": "echo readonly_no_guard"},
            session_id=sid_b,
        )
        self.assertFalse(ro_b["isError"], ro_b)
        self.assertIn("readonly_no_guard", ro_b["data"]["stdout"])
        self.assertNotIn("profile_hint", ro_b["data"])

        # Write command in session B is blocked ONCE by profile guard; small profile is inlined and auto-marked read
        guard_file = tmp_dir / "guard_test.txt"
        write_cmd = (
            f'Set-Content -Path "{guard_file}" -Value "written"'
            if os.name == "nt"
            else f'sh -c "echo written > {guard_file}"'
        )
        blocked_b = self._tool_call(
            "exec_cmd",
            {"target": "bt-prod-host", "cmd": write_cmd},
            session_id=sid_b,
        )
        self.assertTrue(blocked_b["isError"], blocked_b)
        self.assertTrue(blocked_b["data"].get("profile_guard_blocked"))
        self.assertTrue(blocked_b["data"].get("profile_auto_marked_read"))
        self.assertEqual(blocked_b["data"].get("profile", {}).get("panel"), "宝塔面板")
        self.assertIn("get_target_profile", blocked_b["data"]["error"])
        self.assertFalse(guard_file.exists())

        # Retry in session B succeeds immediately without an extra get_target_profile round-trip
        allowed_b = self._tool_call(
            "exec_cmd",
            {"target": "bt-prod-host", "cmd": write_cmd},
            session_id=sid_b,
        )
        self.assertFalse(allowed_b["isError"], allowed_b)
        self.assertTrue(guard_file.is_file())

        # Fresh session C: upload_file is also blocked until profile is read
        st_init_c, hdrs_c, _ = self._mcp_call(
            {"jsonrpc": "2.0", "id": 11, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
        )
        self.assertEqual(st_init_c, 200)
        sid_c = hdrs_c.get("Mcp-Session-Id") or hdrs_c.get("mcp-session-id") or ""
        blocked_up = self._tool_call(
            "upload_file",
            {"target": "bt-prod-host", "remote_path": str(guard_file), "content": "abc"},
            session_id=sid_c,
        )
        self.assertTrue(blocked_up["isError"], blocked_up)
        self.assertTrue(blocked_up["data"].get("profile_guard_blocked"))

        # Explicit get_target_profile still returns full profile
        got_prof = self._tool_call("get_target_profile", {"target": "bt-prod-host"}, session_id=sid_c)
        self.assertFalse(got_prof["isError"], got_prof)
        self.assertEqual(got_prof["data"]["data"]["panel"], "宝塔面板")

        # Web Console /api/admin/exec is recorded with source='web' and never blocked by MCP session guard
        web_st, _, web_body = self._http(
            "/api/admin/exec",
            method="POST",
            body=json.dumps({"target": "bt-prod-host", "cmd": "echo from_web_console"}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.admin_token}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(web_st, 200, web_body)
        self.assertIn("from_web_console", json.loads(web_body.decode("utf-8"))["stdout"])

        # 3) Inspect read-only audit logs and profile via Admin Web APIs
        logs_st, _, logs_body = self._http(
            f"/api/admin/targets/logs?target={agent_id}&limit=50",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(logs_st, 200, logs_body)
        logs_json = json.loads(logs_body.decode("utf-8"))
        self.assertTrue(logs_json["ok"])
        self.assertTrue(logs_json["has_profile"])
        logs = logs_json["logs"]
        self.assertGreaterEqual(len(logs), 6)
        # Newest entry is the Web Console command
        self.assertEqual(logs[0]["source"], "web")
        self.assertEqual(logs[0]["action"], "exec_cmd")
        self.assertIn("from_web_console", logs[0]["response"]["stdout"])
        # Guard-blocked MCP entry is visible in audit logs
        guard_entries = [x for x in logs if x["status"] == "profile_guard_blocked"]
        self.assertGreaterEqual(len(guard_entries), 2)
        self.assertEqual(guard_entries[0]["source"], "mcp")

        # Source filter works
        mcp_only_st, _, mcp_only_body = self._http(
            f"/api/admin/targets/logs?target={agent_id}&source=mcp",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(mcp_only_st, 200)
        mcp_logs = json.loads(mcp_only_body.decode("utf-8"))["logs"]
        self.assertTrue(all(x["source"] == "mcp" for x in mcp_logs))

        # Disconnect target -> offline host logs & profile remain queryable via Admin API
        disc = self._tool_call("disconnect_target", {"target": "bt-prod-host"}, session_id=sid_b)
        self.assertFalse(disc["isError"], disc)
        off_logs_st, _, off_logs_body = self._http(
            f"/api/admin/targets/logs?target={agent_id}",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(off_logs_st, 200, off_logs_body)
        self.assertEqual(json.loads(off_logs_body.decode("utf-8"))["status"], "offline")

        prof_st, _, prof_body = self._http(
            f"/api/admin/targets/profile?target={agent_id}",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(prof_st, 200, prof_body)
        prof_json = json.loads(prof_body.decode("utf-8"))
        self.assertTrue(prof_json["exists"])
        self.assertEqual(prof_json["data"]["panel"], "宝塔面板")

        # Web Console HTML includes read-only log & profile viewer modal
        ui_st, _, ui_body = self._http("/")
        self.assertEqual(ui_st, 200)
        ui_html = ui_body.decode("utf-8")
        self.assertIn("targetLogModal", ui_html)
        self.assertIn("data-view-logs", ui_html)
        self.assertIn("/api/admin/targets/logs", ui_html)
        self.assertIn("/api/admin/targets/profile", ui_html)

    def test_admin_password_dual_login_persistence_and_ui(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-hub-auth-test-"))
        self.temp_dirs.append(tmp_dir)
        auth_file = tmp_dir / ".admin_auth.json"

        state = hub.HubState(
            token=self.admin_token,
            readonly=True,
            auth_file=auth_file,
        )
        srv = hub.OpsHubServer(("127.0.0.1", 0), state)
        port = srv.server_address[1]
        base = f"http://127.0.0.1:{port}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        def _req(path: str, method: str = "GET", payload: dict | None = None, bearer: str = "") -> tuple[int, dict]:
            hdrs: dict[str, str] = {}
            data = None
            if bearer:
                hdrs["Authorization"] = f"Bearer {bearer}"
            if payload is not None:
                data = json.dumps(payload).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    raw = resp.read().decode("utf-8")
                    return resp.status, json.loads(raw) if raw else {}
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8")
                return exc.code, json.loads(raw) if raw else {}

        try:
            # 1) Initial public status: no password configured yet
            st, pub = _req("/api/auth/status")
            self.assertEqual(st, 200)
            self.assertFalse(pub["password_enabled"])
            self.assertTrue(pub["token_enabled"])
            self.assertEqual(pub["password_source"], "none")

            # Password login before configuration fails cleanly with 400
            st, res = _req("/api/admin/auth/login", "POST", {"mode": "password", "password": "MyPassword123"})
            self.assertEqual(st, 400)
            self.assertFalse(res["ok"])

            # 2) Login via MCP_HUB_TOKEN issues an adm_ session token
            st, tok_login = _req("/api/admin/auth/login", "POST", {"mode": "token", "token": self.admin_token})
            self.assertEqual(st, 200, tok_login)
            self.assertTrue(tok_login["ok"])
            self.assertEqual(tok_login["auth_method"], "token")
            tok_sess = tok_login["access_token"]
            self.assertTrue(tok_sess.startswith("adm_"))

            # Web session works for admin APIs, but is rejected on /mcp (MCP strictly requires MCP_HUB_TOKEN)
            st, ov = _req("/api/admin/overview", bearer=tok_sess)
            self.assertEqual(st, 200)
            self.assertEqual(ov["auth"]["auth_method"], "token")
            self.assertTrue(ov["auth"]["via_session"])

            st, _ = _req(
                "/mcp",
                "POST",
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                bearer=tok_sess,
            )
            self.assertEqual(st, 401)

            # 3) Configure custom admin password from panel (short password rejected)
            st, short_res = _req(
                "/api/admin/auth/password",
                "POST",
                {"action": "set", "new_password": "12345"},
                bearer=tok_sess,
            )
            self.assertEqual(st, 400, short_res)

            st, set_res = _req(
                "/api/admin/auth/password",
                "POST",
                {"action": "set", "new_password": "OpsPass#2026"},
                bearer=tok_sess,
            )
            self.assertEqual(st, 200, set_res)
            self.assertTrue(set_res["password_enabled"])
            self.assertEqual(set_res["password_source"], "custom")
            self.assertTrue(set_res.get("access_token", "").startswith("adm_"))
            # Verify plaintext password is NOT stored on disk
            raw_disk = auth_file.read_text(encoding="utf-8")
            self.assertNotIn("OpsPass#2026", raw_disk)
            self.assertIn("pbkdf2_sha256", raw_disk)

            # Public status now reports password_enabled=True
            st, pub2 = _req("/api/auth/status")
            self.assertEqual(st, 200)
            self.assertTrue(pub2["password_enabled"])
            self.assertEqual(pub2["password_source"], "custom")

            # 4) Wrong password fails (401); correct password succeeds (200)
            st, bad_pw = _req("/api/admin/auth/login", "POST", {"mode": "password", "password": "wrong-password"})
            self.assertEqual(st, 401, bad_pw)

            st, pw_login = _req("/api/admin/auth/login", "POST", {"mode": "password", "password": "OpsPass#2026"})
            self.assertEqual(st, 200, pw_login)
            self.assertEqual(pw_login["auth_method"], "password")
            pw_sess_1 = pw_login["access_token"]
            self.assertTrue(pw_sess_1.startswith("adm_"))

            # Second device session
            st, pw_login2 = _req("/api/admin/auth/login", "POST", {"mode": "password", "password": "OpsPass#2026"})
            self.assertEqual(st, 200)
            pw_sess_2 = pw_login2["access_token"]

            # Password-authenticated admin can fetch MCP_HUB_TOKEN on demand for MCP config tab
            st, mcp_tok_res = _req("/api/admin/auth/mcp_token", bearer=pw_sess_1)
            self.assertEqual(st, 200, mcp_tok_res)
            self.assertEqual(mcp_tok_res["token"], self.admin_token)

            # 5) Changing password while logged in via password requires correct current_password
            st, wrong_cur = _req(
                "/api/admin/auth/password",
                "POST",
                {"action": "set", "current_password": "wrong", "new_password": "NewOpsPass#2026"},
                bearer=pw_sess_1,
            )
            self.assertEqual(st, 400, wrong_cur)

            st, chg_res = _req(
                "/api/admin/auth/password",
                "POST",
                {"action": "set", "current_password": "OpsPass#2026", "new_password": "NewOpsPass#2026"},
                bearer=pw_sess_1,
            )
            self.assertEqual(st, 200, chg_res)
            pw_sess_rotated = chg_res["access_token"]
            self.assertNotEqual(pw_sess_rotated, pw_sess_1)
            # Other device session is revoked; rotated current session stays valid
            st, _ = _req("/api/admin/overview", bearer=pw_sess_2)
            self.assertEqual(st, 401)
            st, ov_rot = _req("/api/admin/overview", bearer=pw_sess_rotated)
            self.assertEqual(st, 200)
            self.assertEqual(ov_rot["auth"]["auth_method"], "password")

            # Logout invalidates session
            st, out_res = _req("/api/admin/auth/logout", "POST", {}, bearer=pw_sess_rotated)
            self.assertEqual(st, 200, out_res)
            self.assertTrue(out_res["revoked"])
            st, _ = _req("/api/admin/overview", bearer=pw_sess_rotated)
            self.assertEqual(st, 401)

            # Create a fresh password session before restart to verify persistence across restarts
            st, pre_restart_login = _req(
                "/api/admin/auth/login",
                "POST",
                {"mode": "password", "password": "NewOpsPass#2026"},
            )
            self.assertEqual(st, 200)
            persisted_sess = pre_restart_login["access_token"]
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)

        # 6) Reload HubState from same auth_file (even with a different env admin_password -> custom wins)
        state2 = hub.HubState(
            token=self.admin_token,
            readonly=True,
            admin_password="EnvPassword999",
            auth_file=auth_file,
        )
        self.assertEqual(state2.get_public_auth_status()["password_source"], "custom")
        # Persisted session survives restart
        auth_ok = state2.authenticate_admin_credential(persisted_sess, allow_session=True)
        self.assertIsNotNone(auth_ok)
        self.assertEqual(auth_ok["auth_method"], "password")
        # Custom password works, env password does not override custom
        st_ok, _ = state2.login_admin(mode="password", password="NewOpsPass#2026", client_ip="127.0.0.1")
        self.assertEqual(st_ok, 200)
        st_env, _ = state2.login_admin(mode="password", password="EnvPassword999", client_ip="127.0.0.2")
        self.assertEqual(st_env, 401)

        # Clearing password via direct MCP_HUB_TOKEN bypasses current_password and disables env fallback
        tok_auth = state2.authenticate_admin_credential(self.admin_token)
        clr_st, clr_res = state2.clear_admin_password(auth_info=tok_auth)
        self.assertEqual(clr_st, 200, clr_res)
        self.assertFalse(clr_res["password_enabled"])
        self.assertIsNone(state2.authenticate_admin_credential(persisted_sess, allow_session=True))

        # After restart, cleared password stays disabled even if env password is still set
        state3 = hub.HubState(
            token=self.admin_token,
            readonly=True,
            admin_password="EnvPassword999",
            auth_file=auth_file,
        )
        self.assertFalse(state3.get_public_auth_status()["password_enabled"])

        # 7) Verify Web Console HTML contains dual login, security panel, and quick copy target buttons
        ui_st, _, ui_body = self._http("/")
        self.assertEqual(ui_st, 200)
        ui_html = ui_body.decode("utf-8")
        self.assertIn("loginModePasswordBtn", ui_html)
        self.assertIn("loginModeTokenBtn", ui_html)
        self.assertIn("tab-security", ui_html)
        self.assertIn("adminPasswordForm", ui_html)
        self.assertIn("data-copy-target-name", ui_html)
        self.assertIn("/api/admin/auth/login", ui_html)
        self.assertIn("/api/admin/auth/password", ui_html)

    def test_token_optimizations_phase1_to_phase4_e2e(self) -> None:
        import gzip

        self._spawn_agent("agents/agent.py", [sys.executable], "tok-opt-target")
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops-e2e-tok-"))
        self.temp_dirs.append(tmp_dir)
        out_dir = tmp_dir / "spilled"

        # 1) patch_file E2E (unique match, error cases, replace_all, create_backup, readonly block)
        cfg_file = tmp_dir / "app.conf"
        cfg_file.write_text("port = 8080\nworkers = 2\nmode = dev\nworkers = 2\n", encoding="utf-8", newline="\n")

        # Readonly blocks patch_file
        self.state.set_mode(readonly=True)
        ro_patch = self._tool_call(
            "patch_file",
            {"target": "tok-opt-target", "remote_path": str(cfg_file), "old_text": "mode = dev", "new_text": "mode = prod"},
        )
        self.assertTrue(ro_patch["isError"], ro_patch)
        self.assertTrue(ro_patch["data"].get("readonly_blocked"))
        self.state.set_mode(readonly=False)

        # Ambiguous match without replace_all fails safely
        ambig = self._tool_call(
            "patch_file",
            {"target": "tok-opt-target", "remote_path": str(cfg_file), "old_text": "workers = 2", "new_text": "workers = 4"},
        )
        self.assertTrue(ambig["isError"], ambig)
        self.assertIn("matched 2 times", ambig["data"]["error"])

        # Missing text fails safely
        missing = self._tool_call(
            "patch_file",
            {"target": "tok-opt-target", "remote_path": str(cfg_file), "old_text": "nonexistent_key", "new_text": "x"},
        )
        self.assertTrue(missing["isError"], missing)
        self.assertIn("not found", missing["data"]["error"])

        # Unique replacement with create_backup=True succeeds atomically
        ok_patch = self._tool_call(
            "patch_file",
            {
                "target": "tok-opt-target",
                "remote_path": str(cfg_file),
                "old_text": "mode = dev",
                "new_text": "mode = prod",
                "create_backup": True,
            },
        )
        self.assertFalse(ok_patch["isError"], ok_patch)
        self.assertEqual(ok_patch["data"]["replacements"], 1)
        self.assertTrue(Path(f"{cfg_file}.bak").is_file())
        self.assertIn("mode = prod", cfg_file.read_text(encoding="utf-8"))
        self.assertIn("mode = dev", Path(f"{cfg_file}.bak").read_text(encoding="utf-8"))

        # replace_all=True replaces both occurrences
        all_patch = self._tool_call(
            "patch_file",
            {
                "target": "tok-opt-target",
                "remote_path": str(cfg_file),
                "old_text": "workers = 2",
                "new_text": "workers = 8",
                "replace_all": True,
            },
        )
        self.assertFalse(all_patch["isError"], all_patch)
        self.assertEqual(all_patch["data"]["replacements"], 2)
        self.assertEqual(cfg_file.read_text(encoding="utf-8").count("workers = 8"), 2)

        # Hub-side fallback patch_file (used by agent.sh and legacy agents)
        ag_rec, _ = self.state.resolve_target("tok-opt-target")
        self.assertIsNotNone(ag_rec)
        fb_res = hub._hub_fallback_patch_file(
            self.state,
            ag_rec,
            str(cfg_file),
            "port = 8080",
            "port = 9090",
            replace_all=False,
            create_backup=False,
        )
        self.assertTrue(fb_res["ok"], fb_res)
        self.assertTrue(fb_res.get("fallback"))
        self.assertIn("port = 9090", cfg_file.read_text(encoding="utf-8"))

        # 2) exec_cmd remote grep + tail_lines + enhanced terminal cleaning + oversized single-line spill + error line stats
        noise_script = tmp_dir / "noise_emit.py"
        noise_script.write_text(
            "import sys\n"
            "mode = sys.argv[1]\n"
            "if mode == 'clean':\n"
            "    sys.stdout.write('col1   col2          \\n')\n"
            "    sys.stdout.write('abc\\x08X\\n\\n\\n\\n')\n"
            "    for _ in range(6):\n"
            "        sys.stdout.write('retry failed\\n')\n"
            "    sys.stdout.write('done\\n')\n"
            "elif mode == 'filter':\n"
            "    for i in range(1, 51):\n"
            "        lvl = 'ERROR' if i % 5 == 0 else 'INFO'\n"
            "        sys.stdout.write(f'{lvl} item={i:02d}\\n')\n"
            "elif mode == 'longline':\n"
            "    sys.stdout.write('HEADER\\n' + ('M' * 2600) + '\\nFOOTER\\n')\n"
            "elif mode == 'spillerr':\n"
            "    for i in range(1, 181):\n"
            "        tag = 'ERROR boom' if 40 <= i <= 42 else 'INFO ok'\n"
            "        sys.stdout.write(f'L{i:03d} {tag} ' + ('x' * 55) + '\\n')\n",
            encoding="utf-8",
        )
        py_exe = sys.executable.replace("\\", "/")
        ns_path = str(noise_script).replace("\\", "/")
        mk_cmd = lambda m: (f'& "{sys.executable}" "{noise_script}" {m}' if os.name == "nt" else f'"{py_exe}" "{ns_path}" {m}')

        # Prepare numbered multi-line file for read_file start_line-end_line verification
        lines_file = tmp_dir / "numbered.log"
        lines_file.write_text("".join(f"line-{i:03d}\n" for i in range(1, 31)), encoding="utf-8")

        bridge_resps = self._run_bridge_requests(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "exec_cmd", "arguments": {"target": "tok-opt-target", "cmd": mk_cmd("clean")}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "exec_cmd", "arguments": {"target": "tok-opt-target", "cmd": mk_cmd("filter"), "grep": "ERROR", "tail_lines": 3}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "exec_cmd", "arguments": {"target": "tok-opt-target", "cmd": mk_cmd("longline")}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "exec_cmd", "arguments": {"target": "tok-opt-target", "cmd": mk_cmd("spillerr")}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read_file", "arguments": {"target": "tok-opt-target", "path": str(lines_file), "start_line": 10, "end_line": 15}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "create_join_command", "arguments": {"name": "fmt-test"}}},
            ],
            extra_args=["--output-dir", str(out_dir)],
        )
        bmap = {r["id"]: r for r in bridge_resps}

        # Compact parameter schema is significantly smaller than raw Hub schema
        raw_tools_bytes = len(json.dumps(hub.MCP_TOOLS, ensure_ascii=False).encode("utf-8"))
        compact_tools_bytes = len(json.dumps(bmap[2]["result"]["tools"], ensure_ascii=False).encode("utf-8"))
        self.assertLess(compact_tools_bytes, int(raw_tools_bytes * 0.72))

        # Cleaned exec_cmd: trailing spaces stripped, BS resolved, blank runs collapsed, 6 repeated lines folded
        clean_text = bmap[3]["result"]["content"][0]["text"]
        self.assertIn("col1   col2\n", clean_text)
        self.assertNotIn("col2          ", clean_text)
        self.assertIn("abX\n", clean_text)
        self.assertNotIn("\n\n\n", clean_text)
        self.assertIn("... [repeated 5 more times]", clean_text)

        # Remote grep + tail_lines on exec_cmd
        filt_text = bmap[4]["result"]["content"][0]["text"]
        self.assertNotIn("INFO", filt_text)
        self.assertIn("ERROR item=40", filt_text)
        self.assertIn("ERROR item=50", filt_text)
        self.assertNotIn("ERROR item=35", filt_text)

        # Non-spilled total bytes (<6KB) with >2000-char single line triggers auto-spill
        longline_text = bmap[5]["result"]["content"][0]["text"]
        self.assertIn("spilled=true", longline_text)
        self.assertIn("HEADER", longline_text)
        self.assertIn("FOOTER", longline_text)

        # Spilled output reports omitted error line count
        spillerr_text = bmap[6]["result"]["content"][0]["text"]
        self.assertIn("spilled=true", spillerr_text)
        self.assertIn("3 error lines", spillerr_text)

        # read_file reports exact start_line-end_line/total_lines
        rf_range_text = bmap[7]["result"]["content"][0]["text"]
        self.assertIn("lines=10-15/30", rf_range_text)
        self.assertIn("line-010", rf_range_text)
        self.assertIn("line-015", rf_range_text)

        # create_join_command returns unescaped plain text commands
        join_text = bmap[8]["result"]["content"][0]["text"]
        self.assertTrue(join_text.startswith("[create_join_command code="), join_text)
        self.assertIn("powershell: powershell -NoProfile", join_text)
        self.assertNotIn('\\"', join_text)

        # 3) Bridge --tools-profile core exposes only 9 core tools
        core_resps = self._run_bridge_requests(
            [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}],
            extra_args=["--tools-profile", "core"],
        )
        core_names = {t["name"] for t in core_resps[0]["result"]["tools"]}
        self.assertEqual(len(core_names), 9)
        self.assertIn("patch_file", core_names)
        self.assertNotIn("check_hub_update", core_names)
        self.assertNotIn("list_join_codes", core_names)

        # 4) Hub direct /mcp?compact=1 returns unescaped plain text + compact tools/list + gzip response/request
        gz_req_payload = gzip.compress(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {"name": "exec_cmd", "arguments": {"target": "tok-opt-target", "cmd": mk_cmd("clean")}},
                },
                ensure_ascii=False,
            ).encode("utf-8")
        )
        st_c, hdrs_c, raw_c = self._http(
            "/mcp?compact=1",
            method="POST",
            body=gz_req_payload,
            headers={
                "Authorization": f"Bearer {self.admin_token}",
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
                "Accept-Encoding": "gzip",
            },
        )
        self.assertEqual(st_c, 200)
        if (hdrs_c.get("Content-Encoding") or hdrs_c.get("content-encoding") or "").lower() == "gzip":
            raw_c = gzip.decompress(raw_c)
        c_resp = json.loads(raw_c.decode("utf-8"))
        c_text = c_resp["result"]["content"][0]["text"]
        self.assertTrue(c_text.startswith("[exec_cmd target=tok-opt-target ok=true exit=0]"), c_text)
        self.assertIn("... [repeated 5 more times]", c_text)

        # Verify large /mcp tools/list response is gzip-compressed when client sends Accept-Encoding: gzip
        st_gz, hdrs_gz, body_gz = self._http(
            "/mcp",
            method="POST",
            body=json.dumps({"jsonrpc": "2.0", "id": 100, "method": "tools/list"}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.admin_token}",
                "Content-Type": "application/json",
                "Accept-Encoding": "gzip",
            },
        )
        self.assertEqual(st_gz, 200)
        self.assertEqual((hdrs_gz.get("Content-Encoding") or hdrs_gz.get("content-encoding") or "").lower(), "gzip")
        decompressed_tools = json.loads(gzip.decompress(body_gz).decode("utf-8"))
        self.assertEqual(len(decompressed_tools["result"]["tools"]), 18)

    def test_persistent_long_lived_agent_sessions_across_hub_restart(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="mcp_test_persist_agents_"))
        self.temp_dirs.append(tmp_dir)
        codes_path = tmp_dir / ".join_codes.json"
        agents_path = tmp_dir / ".agents.json"

        # 1. Start Hub #1 with both codes_file and agents_file enabled
        state1 = hub.HubState(
            token="restart-admin-tok",
            readonly=False,
            codes_file=codes_path,
            agents_file=agents_path,
        )
        srv1 = hub.OpsHubServer(("127.0.0.1", 0), state1)
        port = srv1.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
        t1.start()

        perm_proc = None
        short_proc = None
        srv2 = None
        try:
            perm_code = state1.create_join_code(name_override="long-node", permanent=True)["code"]
            short_code = state1.create_join_code(name_override="short-node")["code"]

            # Connect real Python agents: one with permanent code, one with short-lived code
            perm_wd = tmp_dir / "ops-agent-long"
            perm_wd.mkdir(parents=True)
            perm_proc = subprocess.Popen(
                [
                    sys.executable,
                    str(ROOT_DIR / "agents" / "agent.py"),
                    "--hub",
                    base_url,
                    "--code",
                    perm_code,
                    "--workdir",
                    str(perm_wd),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.spawned_procs.append(perm_proc)

            short_wd = tmp_dir / "ops-agent-short"
            short_wd.mkdir(parents=True)
            short_proc = subprocess.Popen(
                [
                    sys.executable,
                    str(ROOT_DIR / "agents" / "agent.py"),
                    "--hub",
                    base_url,
                    "--code",
                    short_code,
                    "--workdir",
                    str(short_wd),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.spawned_procs.append(short_proc)

            deadline = time.time() + 10.0
            long_aid = ""
            short_aid = ""
            while time.time() < deadline:
                tgts = {t["name"]: t for t in state1.list_targets()}
                if "long-node" in tgts and "short-node" in tgts:
                    long_aid = tgts["long-node"]["agent_id"]
                    short_aid = tgts["short-node"]["agent_id"]
                    self.assertTrue(tgts["long-node"]["persistent"])
                    self.assertFalse(tgts["short-node"]["persistent"])
                    break
                time.sleep(0.1)
            self.assertTrue(long_aid, "long-node did not register on Hub #1")
            self.assertTrue(short_aid, "short-node did not register on Hub #1")

            # Rename long-node before restart and verify persisted file stores only hashed token (no plaintext)
            ren = state1.rename_target(long_aid, "prod-survivor")
            self.assertTrue(ren["ok"])
            self.assertTrue(agents_path.is_file())
            saved_raw = agents_path.read_text(encoding="utf-8")
            saved_doc = json.loads(saved_raw)
            self.assertEqual(len(saved_doc["agents"]), 1)
            saved_entry = saved_doc["agents"][0]
            self.assertEqual(saved_entry["agent_id"], long_aid)
            self.assertEqual(saved_entry["name"], "prod-survivor")
            self.assertEqual(len(saved_entry["agent_token_hash"]), 64)
            self.assertNotIn("agent_token\"", saved_raw)
            with state1.lock:
                plain_tok = state1.agents[long_aid].agent_token
            self.assertTrue(plain_tok)
            self.assertNotIn(plain_tok, saved_raw)

            # 2. Simulate Hub restart on the exact same port
            srv1.shutdown()
            srv1.server_close()
            t1.join(timeout=3.0)

            state2 = hub.HubState(
                token="restart-admin-tok",
                readonly=False,
                codes_file=codes_path,
                agents_file=agents_path,
            )
            # Before any heartbeat arrives, restored agent is NOT falsely marked online
            self.assertEqual(state2.list_targets(include_offline=False), [])
            offline_before = state2.list_targets(include_offline=True)
            self.assertEqual(len(offline_before), 1)
            self.assertEqual(offline_before[0]["agent_id"], long_aid)
            self.assertEqual(offline_before[0]["name"], "prod-survivor")
            self.assertEqual(offline_before[0]["status"], "offline")
            self.assertLess(offline_before[0]["last_seen_seconds_ago"], 60)

            srv2 = hub.OpsHubServer(("127.0.0.1", port), state2)
            t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
            t2.start()

            # 3. Long-lived agent automatically resumes online with SAME agent_id & name; short-lived agent exits on 401
            deadline2 = time.time() + 15.0
            resumed = None
            while time.time() < deadline2:
                for t in state2.list_targets(include_offline=False):
                    if t["agent_id"] == long_aid:
                        resumed = t
                        break
                if resumed is not None:
                    break
                time.sleep(0.15)
            self.assertIsNotNone(resumed, "long-lived agent did not resume after Hub restart")
            self.assertEqual(resumed["name"], "prod-survivor")
            self.assertEqual(resumed["status"], "online")
            self.assertTrue(resumed["persistent"])

            # Verify exec_cmd works seamlessly on the resumed target without re-running join command
            ag_resumed, err_res = state2.resolve_target("prod-survivor")
            self.assertIsNone(err_res)
            self.assertIsNotNone(ag_resumed)
            exec_res = state2.dispatch_task(ag_resumed, "exec_cmd", {"cmd": "echo survived_restart_ok"}, wait_timeout=10.0)
            self.assertTrue(exec_res.get("ok"), exec_res)
            self.assertIn("survived_restart_ok", exec_res.get("stdout", ""))

            # Short-lived agent gets 401 from restarted Hub and exits cleanly
            short_out, _ = short_proc.communicate(timeout=12)
            self.assertEqual(short_proc.returncode, 0)
            self.assertIn("DISCONNECTED status=401", short_out)
            self.assertFalse(short_wd.exists())

            # Permanent code 'uses' did NOT increase on restart recovery
            self.assertEqual(state2.join_codes[perm_code]["uses"], 1)

            # 4. Explicit disconnect removes persistent agent from disk so it won't resurrect on next restart
            disc = state2.disconnect_target("prod-survivor")
            self.assertTrue(disc["ok"])
            perm_out, _ = perm_proc.communicate(timeout=10)
            self.assertEqual(perm_proc.returncode, 0)
            self.assertFalse(perm_wd.exists())
            saved_after_disc = json.loads(agents_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_after_disc["agents"], [])

            srv2.shutdown()
            srv2.server_close()
            t2.join(timeout=3.0)
            srv2 = None
        finally:
            if srv2 is not None:
                try:
                    srv2.shutdown()
                    srv2.server_close()
                except Exception:
                    pass
            for p in (perm_proc, short_proc):
                if p is not None and p.poll() is None:
                    p.terminate()

        # 5. Lifecycle edge cases: finite non-expiring code, revoke, purge_offline, static_join_key rotation, stale pruning
        codes_e = tmp_dir / "edge_codes.json"
        agents_e = tmp_dir / "edge_agents.json"
        st_e1 = hub.HubState(
            token="t",
            static_join_key="static-key-v1",
            codes_file=codes_e,
            agents_file=agents_e,
        )
        # (a) Non-expiring code with max_uses=1 and idle=0 persists and survives restart without consuming uses
        fin_code = st_e1.create_join_code(name_override="finite-perm", ttl_minutes=0, idle_minutes=0, max_uses=1)["code"]
        fin_rec, err = st_e1.register_agent(fin_code, "h-fin", "", "Linux", "x64", "py", "/", "root", "1.1.1.1", None)
        self.assertIsNone(err)
        self.assertTrue(fin_rec.persistent)
        fin_tok = fin_rec.agent_token

        # (b) Permanent code with explicit --idle 30 is NOT persisted, while default idle=0 IS persisted
        perm_e = st_e1.create_join_code(name_override="perm-edge", permanent=True)["code"]
        temp_idle_rec, err = st_e1.register_agent(perm_e, "h-idle30", "", "Linux", "x64", "py", "/", "root", "1.1.1.2", 30)
        self.assertIsNone(err)
        self.assertFalse(temp_idle_rec.persistent)
        perm_off_rec, err = st_e1.register_agent(perm_e, "h-permoff", "", "Linux", "x64", "py", "/", "root", "1.1.1.7", None)
        self.assertIsNone(err)
        self.assertTrue(perm_off_rec.persistent)
        perm_off_tok = perm_off_rec.agent_token

        # (c) Static join key with idle=0 persists
        static_rec, err = st_e1.register_agent("static-key-v1", "h-static", "", "Linux", "x64", "py", "/", "root", "1.1.1.3", 0)
        self.assertIsNone(err)
        self.assertTrue(static_rec.persistent)
        static_tok = static_rec.agent_token

        # (d) Revoked permanent code without disconnect_targets stays online now, but is NOT restored after restart
        rev_code = st_e1.create_join_code(name_override="rev-perm", permanent=True)["code"]
        rev_rec, err = st_e1.register_agent(rev_code, "h-rev", "", "Linux", "x64", "py", "/", "root", "1.1.1.4", None)
        self.assertIsNone(err)
        self.assertTrue(rev_rec.persistent)
        rev_tok = rev_rec.agent_token
        self.assertTrue(st_e1.revoke_join_code(rev_code, disconnect_targets=False)["ok"])
        self.assertIsNotNone(st_e1.authenticate_agent(rev_rec.agent_id, rev_tok))

        # Reload with same static_join_key -> fin_rec, perm_off_rec, static_rec restored; temp_idle_rec & rev_rec NOT restored
        st_e2 = hub.HubState(
            token="t",
            static_join_key="static-key-v1",
            codes_file=codes_e,
            agents_file=agents_e,
        )
        self.assertIsNotNone(st_e2.authenticate_agent(fin_rec.agent_id, fin_tok))
        self.assertIsNotNone(st_e2.authenticate_agent(perm_off_rec.agent_id, perm_off_tok))
        self.assertIsNotNone(st_e2.authenticate_agent(static_rec.agent_id, static_tok))
        self.assertIsNone(st_e2.authenticate_agent(temp_idle_rec.agent_id, temp_idle_rec.agent_token))
        self.assertIsNone(st_e2.authenticate_agent(rev_rec.agent_id, rev_tok))

        # Revoke active perm_e with disconnect_targets=True while perm_off_rec is offline -> immediately blocked
        self.assertTrue(st_e2.revoke_join_code(perm_e, disconnect_targets=True)["ok"])
        self.assertIsNone(st_e2.authenticate_agent(perm_off_rec.agent_id, perm_off_tok))

        # Purging inactive (used) fin_code does not drop already-persisted fin_rec
        self.assertGreaterEqual(st_e2.purge_inactive_codes(), 1)
        st_e2b = hub.HubState(
            token="t",
            static_join_key="static-key-v1",
            codes_file=codes_e,
            agents_file=agents_e,
        )
        self.assertIsNotNone(st_e2b.authenticate_agent(fin_rec.agent_id, fin_tok))

        # Rotating static_join_key invalidates persisted static_rec on reload
        st_e3 = hub.HubState(
            token="t",
            static_join_key="static-key-v2",
            codes_file=codes_e,
            agents_file=agents_e,
        )
        self.assertIsNone(st_e3.authenticate_agent(static_rec.agent_id, static_tok))

        # Purge offline removes persisted agents from disk
        self.assertEqual(st_e3.purge_offline_targets(), 1)
        st_e4 = hub.HubState(token="t", codes_file=codes_e, agents_file=agents_e)
        self.assertIsNone(st_e4.authenticate_agent(fin_rec.agent_id, fin_tok))
        p_code2 = st_e4.create_join_code(name_override="purge-me", permanent=True)["code"]
        p_rec2, _ = st_e4.register_agent(p_code2, "h-purge", "", "Linux", "x64", "py", "/", "root", "1.1.1.5", None)
        p_tok2 = p_rec2.agent_token
        st_e5 = hub.HubState(token="t", codes_file=codes_e, agents_file=agents_e)
        self.assertIsNotNone(st_e5.authenticate_agent(p_rec2.agent_id, p_tok2))
        self.assertEqual(st_e5.purge_offline_targets(), 1)
        st_e6 = hub.HubState(token="t", codes_file=codes_e, agents_file=agents_e)
        self.assertIsNone(st_e6.authenticate_agent(p_rec2.agent_id, p_tok2))

        # Stale offline persisted agent (> 30 days) is pruned on load
        p_rec3, _ = st_e6.register_agent(p_code2, "h-stale", "", "Linux", "x64", "py", "/", "root", "1.1.1.6", None)
        p_tok3 = p_rec3.agent_token
        stale_doc = json.loads(agents_e.read_text(encoding="utf-8"))
        stale_doc["agents"][0]["last_seen_at"] = time.time() - (hub.PERSISTED_AGENT_MAX_OFFLINE_SECONDS + 120)
        agents_e.write_text(json.dumps(stale_doc), encoding="utf-8")
        st_e7 = hub.HubState(token="t", codes_file=codes_e, agents_file=agents_e)
        self.assertIsNone(st_e7.authenticate_agent(p_rec3.agent_id, p_tok3))

        # CLI --agents-file parsing check
        parsed_cli = hub.parse_args(["--agents-file", str(agents_path)])
        self.assertEqual(parsed_cli.agents_file, str(agents_path))

    def test_lan_direct_network_matching_and_readonly_classifier(self) -> None:
        # Same public IP matches
        ok, reason = hub._is_same_network("203.0.113.10", ["192.168.1.5"], "203.0.113.10", ["192.168.1.8"])
        self.assertTrue(ok)
        self.assertEqual(reason, "same_public_ip")

        # Same /24 private LAN matches even if remote_ip differs (e.g. dual NAT / VPN)
        ok, reason = hub._is_same_network("203.0.113.10", ["192.168.50.10"], "198.51.100.20", ["192.168.50.99"])
        self.assertTrue(ok)
        self.assertEqual(reason, "same_lan_subnet")

        # Configured cross-subnet CIDR matches
        ok, reason = hub._is_same_network(
            "203.0.113.10", ["10.1.2.3"], "198.51.100.20", ["10.9.8.7"], extra_subnets=["10.0.0.0/8"]
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "configured_subnet")

        # Different networks do not match
        ok, reason = hub._is_same_network("203.0.113.10", ["192.168.1.5"], "198.51.100.20", ["10.20.30.40"])
        self.assertFalse(ok)
        self.assertEqual(reason, "different_network")

        # Direct URL sanitizer blocks public IPs, metadata IPs, and loopback unless allowed
        sanitized = hub._sanitize_direct_urls(
            [
                "http://169.254.169.254:80",
                "http://8.8.8.8:18787",
                "http://127.0.0.1:18787",
                "http://192.168.1.10:18787",
                "http://100.64.1.2:18787",
            ],
            allow_loopback=False,
        )
        self.assertEqual(sanitized, ["http://192.168.1.10:18787", "http://100.64.1.2:18787"])

        # Same /24 URL is prioritized first for agent
        ordered = hub._sort_direct_urls_for_agent(
            ["http://172.18.0.1:18787", "http://192.168.50.10:18787", "http://10.0.0.5:18787"],
            ["192.168.50.88"],
        )
        self.assertEqual(ordered[0], "http://192.168.50.10:18787")

        # Bridge conservative readonly classifier
        import mcp_stdio_bridge as bridge_mod

        self.assertTrue(bridge_mod._is_strictly_readonly_cmd("ls -la /tmp", "Linux 6.1"))
        self.assertTrue(bridge_mod._is_strictly_readonly_cmd("ps aux | grep python | head -n 5", "Linux 6.1"))
        self.assertTrue(bridge_mod._is_strictly_readonly_cmd("systemctl status nginx", "Linux 6.1"))
        self.assertFalse(bridge_mod._is_strictly_readonly_cmd("systemctl restart nginx", "Linux 6.1"))
        self.assertFalse(bridge_mod._is_strictly_readonly_cmd("echo hi > /tmp/x", "Linux 6.1"))
        self.assertFalse(bridge_mod._is_strictly_readonly_cmd("rm -rf /tmp/foo", "Linux 6.1"))
        self.assertFalse(bridge_mod._is_strictly_readonly_cmd("find /tmp -delete", "Linux 6.1"))
        self.assertTrue(bridge_mod._is_strictly_readonly_cmd("Get-Process | Sort-Object CPU", "Windows 10.0"))
        self.assertFalse(bridge_mod._is_strictly_readonly_cmd("Restart-Service Spooler", "Windows 10.0"))

    def test_lan_direct_full_bypass_security_streaming_and_fallback(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="mcp_test_landirect_"))
        self.temp_dirs.append(tmp_dir)

        code = self._tool_call("create_join_command", {"name": "lan-py", "max_uses": 3})["data"]["code"]
        py_wd = tmp_dir / "ops-agent-lan-py"
        py_wd.mkdir(parents=True)
        py_proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT_DIR / "agents" / "agent.py"),
                "--hub",
                self.base_url,
                "--code",
                code,
                "--workdir",
                str(py_wd),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(py_proc)
        py_tgt = self._wait_for_target("lan-py")
        self.assertTrue(py_tgt.get("direct_capable"))
        self.assertTrue(bool(py_tgt.get("lan_ips")))

        # Start Bridge in raw mode with LAN direct enabled
        bridge_proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT_DIR / "mcp_stdio_bridge.py"),
                "--url",
                f"{self.base_url}/mcp",
                "--token",
                self.admin_token,
                "--raw",
                "--lan-direct",
                "--lan-direct-port",
                "0",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.spawned_procs.append(bridge_proc)

        def bridge_rpc(req_obj: dict) -> dict:
            assert bridge_proc.stdin is not None and bridge_proc.stdout is not None
            bridge_proc.stdin.write(json.dumps(req_obj, ensure_ascii=False) + "\n")
            bridge_proc.stdin.flush()
            line = bridge_proc.stdout.readline()
            self.assertTrue(line, "bridge returned EOF unexpectedly")
            return json.loads(line)

        def bridge_call(req_id: int, name: str, arguments: dict) -> tuple[dict, bool]:
            resp = bridge_rpc({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            })
            self.assertIn("result", resp, f"unexpected rpc response: {resp}")
            res = resp["result"]
            data = json.loads(res["content"][0]["text"])
            return data, bool(res.get("isError", False))

        init_resp = bridge_rpc({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": hub.PROTOCOL_VERSION_STREAMABLE,
                "capabilities": {},
                "clientInfo": {"name": "lan-test", "version": "1.0"},
            },
        })
        self.assertIn("result", init_resp)

        # 1. Readonly exec_cmd goes directly over LAN without Hub relay
        ro_cmd = "whoami" if os.name == "nt" else "uname -s"
        exec_data, exec_err = bridge_call(2, "exec_cmd", {"target": "lan-py", "cmd": ro_cmd})
        self.assertFalse(exec_err, f"exec failed: {exec_data}")
        self.assertTrue(exec_data["ok"])
        self.assertEqual(exec_data.get("transport"), "lan_direct")

        # 2. Switch Hub to readonly -> write ops via LAN direct MUST still be blocked by Hub authority
        self.state.set_mode(readonly=True)
        ro_write, ro_write_err = bridge_call(
            3,
            "upload_file",
            {"target": "lan-py", "remote_path": str(tmp_dir / "blocked.txt"), "content": "nope"},
        )
        self.assertTrue(ro_write_err)
        self.assertTrue(ro_write.get("readonly_blocked"))

        ro_patch, ro_patch_err = bridge_call(
            4,
            "patch_file",
            {"target": "lan-py", "remote_path": str(tmp_dir / "blocked.txt"), "old_text": "a", "new_text": "b"},
        )
        self.assertTrue(ro_patch_err)
        self.assertTrue(ro_patch.get("readonly_blocked"))

        # 3. Switch back to read-write -> upload_file, patch_file, read_file all traverse LAN direct
        self.state.set_mode(readonly=False)
        target_txt = tmp_dir / "lan_note.txt"
        up_data, up_err = bridge_call(
            5,
            "upload_file",
            {"target": "lan-py", "remote_path": str(target_txt), "content": "line1\nhello=world\n"},
        )
        self.assertFalse(up_err, f"upload_file failed: {up_data}")
        self.assertEqual(up_data.get("transport"), "lan_direct")

        patch_data, patch_err = bridge_call(
            6,
            "patch_file",
            {"target": "lan-py", "remote_path": str(target_txt), "old_text": "hello=world", "new_text": "hello=lan_direct"},
        )
        self.assertFalse(patch_err, f"patch_file failed: {patch_data}")
        self.assertEqual(patch_data.get("transport"), "lan_direct")

        read_data, read_err = bridge_call(7, "read_file", {"target": "lan-py", "path": str(target_txt)})
        self.assertFalse(read_err, f"read_file failed: {read_data}")
        self.assertEqual(read_data.get("transport"), "lan_direct")
        self.assertIn("hello=lan_direct", read_data.get("content", ""))

        # 4. Zero-relay streaming upload_local_file & download_remote_file over LAN direct
        src_bin = tmp_dir / "src_payload.bin"
        dst_remote = tmp_dir / "remote_payload.bin"
        dst_local = tmp_dir / "downloaded_payload.bin"
        raw_blob = os.urandom(256 * 1024 + 137)
        expected_sha = hashlib.sha256(raw_blob).hexdigest()
        src_bin.write_bytes(raw_blob)

        ul_data, ul_err = bridge_call(
            8,
            "upload_local_file",
            {"target": "lan-py", "local_path": str(src_bin), "remote_path": str(dst_remote)},
        )
        self.assertFalse(ul_err, f"upload_local_file failed: {ul_data}")
        self.assertEqual(ul_data.get("transport"), "lan_direct")
        self.assertEqual(ul_data.get("sha256"), expected_sha)
        self.assertEqual(dst_remote.read_bytes(), raw_blob)

        dl_data, dl_err = bridge_call(
            9,
            "download_remote_file",
            {"target": "lan-py", "remote_path": str(dst_remote), "local_path": str(dst_local)},
        )
        self.assertFalse(dl_err, f"download_remote_file failed: {dl_data}")
        self.assertEqual(dl_data.get("transport"), "lan_direct")
        self.assertEqual(dl_data.get("sha256"), expected_sha)
        self.assertEqual(dst_local.read_bytes(), raw_blob)

        # 5. Audit logs must be recorded on cloud Hub with transport=lan_direct
        deadline = time.time() + 5.0
        found_lan_audit = False
        while time.time() < deadline:
            logs_res = self.state.get_target_logs("lan-py", limit=50)
            logs_list = logs_res.get("logs") or []
            if any((item.get("request") or {}).get("transport") == "lan_direct" for item in logs_list):
                found_lan_audit = True
                break
            time.sleep(0.1)
        self.assertTrue(found_lan_audit, "expected LAN direct audit entry on Hub")

        # 6. Node.js agent LAN direct verification if node is installed
        if shutil.which("node"):
            node_wd = tmp_dir / "ops-agent-lan-node"
            node_wd.mkdir(parents=True)
            node_proc = subprocess.Popen(
                [
                    "node",
                    str(ROOT_DIR / "agents" / "agent.mjs"),
                    "--hub",
                    self.base_url,
                    "--code",
                    code,
                    "--name",
                    "lan-node",
                    "--workdir",
                    str(node_wd),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.spawned_procs.append(node_proc)
            node_tgt = self._wait_for_target("lan-node")
            self.assertTrue(node_tgt.get("direct_capable"))

            node_exec, node_err = bridge_call(10, "exec_cmd", {"target": "lan-node", "cmd": ro_cmd})
            self.assertFalse(node_err, f"node exec failed: {node_exec}")
            self.assertEqual(node_exec.get("transport"), "lan_direct")

        # 7. PowerShell agent LAN direct verification on Windows
        if os.name == "nt":
            ps_bin = shutil.which("powershell") or shutil.which("pwsh")
            if ps_bin:
                ps_code = self._tool_call("create_join_command", {"name": "lan-ps"})["data"]["code"]
                ps_wd = tmp_dir / "ops-agent-lan-ps"
                ps_wd.mkdir(parents=True)
                ps_proc = subprocess.Popen(
                    [
                        ps_bin,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(ROOT_DIR / "agents" / "agent.ps1"),
                        "-Hub",
                        self.base_url,
                        "-Code",
                        ps_code,
                        "-Workdir",
                        str(ps_wd),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.spawned_procs.append(ps_proc)
                ps_tgt = self._wait_for_target("lan-ps")
                self.assertTrue(ps_tgt.get("direct_capable"))

                ps_exec, ps_err = bridge_call(11, "exec_cmd", {"target": "lan-ps", "cmd": "whoami"})
                self.assertFalse(ps_err, f"ps exec failed: {ps_exec}")
                self.assertEqual(ps_exec.get("transport"), "lan_direct")

        # 8. Different-network target transparently falls back to cloud Hub relay
        diff_code = self._tool_call("create_join_command", {"name": "remote-cloud"})["data"]["code"]
        rem_wd = tmp_dir / "ops-agent-remote"
        rem_wd.mkdir(parents=True)
        rem_proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT_DIR / "agents" / "agent.py"),
                "--hub",
                self.base_url,
                "--code",
                diff_code,
                "--workdir",
                str(rem_wd),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.spawned_procs.append(rem_proc)
        rem_tgt = self._wait_for_target("remote-cloud")
        # Simulate target in a totally different public & private network
        with self.state.lock:
            ag_rem = self.state.agents[rem_tgt["agent_id"]]
            ag_rem.remote_ip = "203.0.113.99"
            ag_rem.lan_ips = ["10.250.250.9"]

        fb_data, fb_err = bridge_call(12, "exec_cmd", {"target": "remote-cloud", "cmd": ro_cmd})
        self.assertFalse(fb_err, f"fallback exec failed: {fb_data}")
        self.assertTrue(fb_data["ok"])
        self.assertIsNone(fb_data.get("transport"))

        # Clean shutdown of bridge
        assert bridge_proc.stdin is not None
        bridge_proc.stdin.close()
        bridge_proc.wait(timeout=5)

        # 9. Verify compact (non-raw) mode preserves clean header while using LAN direct, and --no-lan-direct disables bypass
        bridge_compact = subprocess.Popen(
            [
                sys.executable,
                str(ROOT_DIR / "mcp_stdio_bridge.py"),
                "--url",
                f"{self.base_url}/mcp",
                "--token",
                self.admin_token,
                "--lan-direct",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.spawned_procs.append(bridge_compact)
        assert bridge_compact.stdin is not None and bridge_compact.stdout is not None and bridge_compact.stderr is not None
        bridge_compact.stdin.write(json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "exec_cmd", "arguments": {"target": "lan-py", "cmd": ro_cmd}},
        }) + "\n")
        bridge_compact.stdin.flush()
        compact_resp = json.loads(bridge_compact.stdout.readline())
        compact_text = compact_resp["result"]["content"][0]["text"]
        self.assertTrue(compact_text.startswith("[exec_cmd target=lan-py ok=true exit=0]"))
        bridge_compact.stdin.close()
        bridge_compact.wait(timeout=5)
        compact_stderr = bridge_compact.stderr.read()
        self.assertIn("LAN direct connected: target=lan-py", compact_stderr)

        bridge_nolandirect = subprocess.Popen(
            [
                sys.executable,
                str(ROOT_DIR / "mcp_stdio_bridge.py"),
                "--url",
                f"{self.base_url}/mcp",
                "--token",
                self.admin_token,
                "--raw",
                "--no-lan-direct",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.spawned_procs.append(bridge_nolandirect)
        assert bridge_nolandirect.stdin is not None and bridge_nolandirect.stdout is not None
        bridge_nolandirect.stdin.write(json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "exec_cmd", "arguments": {"target": "lan-py", "cmd": ro_cmd}},
        }) + "\n")
        bridge_nolandirect.stdin.flush()
        no_lan_resp = json.loads(bridge_nolandirect.stdout.readline())
        no_lan_data = json.loads(no_lan_resp["result"]["content"][0]["text"])
        self.assertTrue(no_lan_data["ok"])
        self.assertIsNone(no_lan_data.get("transport"))
        bridge_nolandirect.stdin.close()
        bridge_nolandirect.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
