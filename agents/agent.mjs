#!/usr/bin/env node
import { spawnSync } from "child_process";
import fs from "fs";
import http from "http";
import https from "https";
import os from "os";
import path from "path";

const USER_AGENT = "ops-agent/1.0";
let stopRequested = false;
process.on("SIGINT", () => { stopRequested = true; });
process.on("SIGTERM", () => { stopRequested = true; });

function extractErrorMessage(data, raw) {
  if (data && typeof data === "object") {
    if (data.error) return String(data.error);
    const parts = ["title", "detail", "message"]
      .map((k) => (data[k] ? String(data[k]).trim() : ""))
      .filter(Boolean);
    if (parts.length > 0) return parts.join(" - ");
  }
  const clean = String(raw || "").trim();
  return clean || "unknown error";
}

function parseArgs(argv) {
  const args = { hub: "", code: "", name: "", idle: null, workdir: "", insecure: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--hub" && i + 1 < argv.length) { args.hub = argv[++i]; }
    else if (a === "--code" && i + 1 < argv.length) { args.code = argv[++i]; }
    else if (a === "--name" && i + 1 < argv.length) { args.name = argv[++i]; }
    else if (a === "--idle" && i + 1 < argv.length) {
      const parsed = parseInt(argv[++i], 10);
      if (!Number.isNaN(parsed)) args.idle = parsed;
    }
    else if (a === "--workdir" && i + 1 < argv.length) { args.workdir = argv[++i]; }
    else if (a === "--insecure") { args.insecure = true; }
  }
  return args;
}

function httpJson(urlStr, { method = "GET", payload = null, token = "", timeoutMs = 35000, insecure = false } = {}) {
  return new Promise((resolve) => {
    const u = new URL(urlStr);
    const mod = u.protocol === "https:" ? https : http;
    const body = payload !== null ? Buffer.from(JSON.stringify(payload), "utf8") : null;
    const headers = {
      Accept: "application/json",
      "User-Agent": USER_AGENT,
    };
    if (body) {
      headers["Content-Type"] = "application/json; charset=utf-8";
      headers["Content-Length"] = String(body.length);
    }
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }

    const opts = {
      protocol: u.protocol,
      hostname: u.hostname,
      port: u.port || (u.protocol === "https:" ? 443 : 80),
      path: `${u.pathname}${u.search}`,
      method,
      headers,
      timeout: timeoutMs,
    };
    if (u.protocol === "https:" && insecure) {
      opts.rejectUnauthorized = false;
    }

    const req = mod.request(opts, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        let parsed = null;
        if (raw) {
          try { parsed = JSON.parse(raw); } catch (_) { parsed = null; }
        }
        resolve({ status: res.statusCode || 0, data: parsed, raw });
      });
    });

    req.on("timeout", () => {
      req.destroy(new Error("request timeout"));
    });
    req.on("error", (err) => {
      resolve({ status: 0, data: null, raw: err.message });
    });

    if (body) req.write(body);
    req.end();
  });
}

function truncateBuf(buf, maxBytes) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf || ""), "utf8");
  if (b.length <= maxBytes) {
    return { text: b.toString("utf8"), truncated: false };
  }
  return { text: b.subarray(0, maxBytes).toString("utf8"), truncated: true };
}

function execCmd(task) {
  const cmd = String(task.cmd || "");
  const timeoutSec = Math.max(1, Math.min(120, parseInt(task.timeout_seconds || 30, 10)));
  const maxBytes = Math.max(512, Math.min(262144, parseInt(task.max_bytes || 32768, 10)));
  const cwd = String(task.cwd || "").trim() || undefined;

  if (cwd && !fs.existsSync(cwd)) {
    return { ok: false, exit_code: 1, error: `cwd does not exist: ${cwd}` };
  }

  const isWin = process.platform === "win32";
  const bin = isWin ? "cmd" : "/bin/sh";
  const binArgs = isWin ? ["/c", cmd] : ["-c", cmd];

  const res = spawnSync(bin, binArgs, {
    cwd,
    timeout: timeoutSec * 1000,
    maxBuffer: Math.max(maxBytes * 2, 1024 * 1024),
  });

  if (res.error && res.error.code === "ETIMEDOUT") {
    const out = truncateBuf(res.stdout, Math.floor(maxBytes / 2));
    const err = truncateBuf(res.stderr, Math.floor(maxBytes / 2));
    return {
      ok: false,
      exit_code: 124,
      stdout: out.text,
      stderr: err.text,
      truncated: true,
      error: `command timed out after ${timeoutSec}s`,
    };
  }
  if (res.error) {
    return { ok: false, exit_code: 1, error: res.error.message };
  }

  const out = truncateBuf(res.stdout, maxBytes);
  const outLen = Buffer.byteLength(out.text, "utf8");
  const rem = Math.max(256, maxBytes - outLen);
  const err = truncateBuf(res.stderr, out.truncated ? Math.min(Math.floor(maxBytes / 2), rem) : rem);
  const code = typeof res.status === "number" ? res.status : 1;

  return {
    ok: code === 0,
    exit_code: code,
    stdout: out.text,
    stderr: err.text,
    truncated: out.truncated || err.truncated,
  };
}

function readFileTask(task) {
  const filePath = String(task.path || "").trim();
  if (!filePath) return { ok: false, error: "path is required" };
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    return { ok: false, error: `file not found: ${filePath}` };
  }

  const tailLines = Math.max(1, Math.min(5000, parseInt(task.tail_lines || 200, 10)));
  const startLine = task.start_line !== undefined && task.start_line !== null ? parseInt(task.start_line, 10) : null;
  const endLine = task.end_line !== undefined && task.end_line !== null ? parseInt(task.end_line, 10) : null;
  const grepText = String(task.grep || "");
  const maxBytes = Math.max(512, Math.min(262144, parseInt(task.max_bytes || 65536, 10)));

  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const lines = raw.split(/(?<=\n)/);
    const totalLines = lines.length;
    let selected;
    if (startLine !== null || endLine !== null) {
      const s = Math.max(1, startLine || 1) - 1;
      const e = endLine !== null ? endLine : totalLines;
      selected = lines.slice(s, e);
      if (grepText) selected = selected.filter((ln) => ln.includes(grepText));
    } else {
      const filtered = grepText ? lines.filter((ln) => ln.includes(grepText)) : lines;
      selected = filtered.slice(-tailLines);
    }

    const joined = selected.join("");
    const buf = Buffer.from(joined, "utf8");
    const truncated = buf.length > maxBytes;
    const content = truncated ? buf.subarray(buf.length - maxBytes).toString("utf8") : joined;
    return {
      ok: true,
      path: filePath,
      total_lines: totalLines,
      returned_lines: selected.length,
      truncated,
      content,
    };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

function uploadFileTask(task) {
  const remotePath = String(task.remote_path || "").trim();
  if (!remotePath) return { ok: false, error: "remote_path is required" };
  const content = String(task.content || "");
  const isB64 = Boolean(task.is_base64);
  const chmodStr = String(task.chmod || "").trim();

  try {
    const parent = path.dirname(path.resolve(remotePath));
    fs.mkdirSync(parent, { recursive: true });
    const raw = isB64 ? Buffer.from(content, "base64") : Buffer.from(content, "utf8");
    fs.writeFileSync(remotePath, raw);
    if (chmodStr && process.platform !== "win32") {
      fs.chmodSync(remotePath, parseInt(chmodStr, 8));
    }
    return { ok: true, remote_path: remotePath, bytes_written: raw.length };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

function cleanupWorkdir(workdir) {
  if (!workdir) return;
  try {
    const abs = path.resolve(workdir);
    if (path.basename(abs).startsWith("ops-agent-") && fs.existsSync(abs)) {
      fs.rmSync(abs, { recursive: true, force: true });
    }
  } catch (_) {}
}

function sleepMs(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.hub || !args.code) {
    console.error("Usage: agent.mjs --hub <url> --code <code> [--name <name>] [--idle <min>] [--workdir <dir>] [--insecure]");
    process.exit(1);
  }
  const hub = args.hub.replace(/\/+$/, "");
  let username = "unknown";
  try { username = os.userInfo().username || "unknown"; } catch (_) {
    username = process.env.USER || process.env.USERNAME || "unknown";
  }

  const regPayload = {
    code: args.code,
    hostname: os.hostname(),
    name: args.name,
    os: `${os.type()} ${os.release()}`,
    arch: os.arch(),
    runtime: `node-${process.version}`,
    cwd: process.cwd(),
    user: username,
  };
  if (args.idle !== null) {
    regPayload.idle_minutes = args.idle;
  }

  const reg = await httpJson(`${hub}/api/agent/register?proto=json`, {
    method: "POST",
    payload: regPayload,
    timeoutMs: 15000,
    insecure: args.insecure,
  });

  if (reg.status !== 200 || !reg.data || !reg.data.ok) {
    const errMsg = extractErrorMessage(reg.data, reg.raw);
    console.error(`REGISTER_FAILED status=${reg.status} error=${errMsg}`);
    process.exit(1);
  }

  const { agent_id, agent_token, target_name, idle_minutes } = reg.data;
  const rawIdle = idle_minutes !== undefined && idle_minutes !== null
    ? Number(idle_minutes)
    : (args.idle !== null ? args.idle : 30);
  const idleMin = Number.isFinite(rawIdle) ? rawIdle : 30;
  const idleMs = idleMin <= 0 ? 0 : Math.max(60, idleMin * 60) * 1000;
  const idleLabel = idleMs <= 0 ? "never" : `${idleMin}m`;
  console.log(`REGISTERED target=${target_name} id=${agent_id} runtime=${regPayload.runtime} idle=${idleLabel}`);

  let lastTaskAt = Date.now();
  let consecutiveErrors = 0;

  try {
    while (!stopRequested) {
      if (idleMs > 0 && Date.now() - lastTaskAt >= idleMs) {
        console.log(`IDLE_TIMEOUT exiting after ${Math.floor(idleMs / 1000)}s`);
        break;
      }

      const poll = await httpJson(`${hub}/api/agent/poll?id=${encodeURIComponent(agent_id)}&wait=25&proto=json`, {
        method: "GET",
        token: agent_token,
        timeoutMs: 35000,
        insecure: args.insecure,
      });

      if (poll.status === 204) {
        consecutiveErrors = 0;
        continue;
      }
      if (poll.status === 401 || poll.status === 410) {
        console.log(`DISCONNECTED status=${poll.status}`);
        break;
      }
      if (poll.status !== 200 || !poll.data || typeof poll.data !== "object") {
        consecutiveErrors += 1;
        if (idleMs > 0 && consecutiveErrors >= 12) {
          console.error("TOO_MANY_POLL_ERRORS exiting");
          break;
        }
        const maxBackoff = idleMs <= 0 ? 30000 : 10000;
        await sleepMs(Math.min(maxBackoff, consecutiveErrors * 2000));
        continue;
      }

      consecutiveErrors = 0;
      const task = poll.data.task;
      if (!task || typeof task !== "object") continue;

      lastTaskAt = Date.now();
      const taskId = String(task.task_id || "");
      const action = String(task.action || "");
      let result;

      if (action === "shutdown") {
        await httpJson(`${hub}/api/agent/result?proto=json`, {
          method: "POST",
          payload: { agent_id, task_id: taskId, result: { ok: true, stopping: true } },
          token: agent_token,
          timeoutMs: 10000,
          insecure: args.insecure,
        });
        console.log("SHUTDOWN_BY_HUB exiting");
        break;
      } else if (action === "exec_cmd") {
        result = execCmd(task);
      } else if (action === "read_file") {
        result = readFileTask(task);
      } else if (action === "upload_file") {
        result = uploadFileTask(task);
      } else {
        result = { ok: false, error: `unsupported action: ${action}` };
      }

      await httpJson(`${hub}/api/agent/result?proto=json`, {
        method: "POST",
        payload: { agent_id, task_id: taskId, result },
        token: agent_token,
        timeoutMs: 20000,
        insecure: args.insecure,
      });
    }
  } finally {
    cleanupWorkdir(args.workdir);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
