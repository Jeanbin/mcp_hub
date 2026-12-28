#!/usr/bin/env node
import { spawn, spawnSync } from "child_process";
import crypto from "crypto";
import fs from "fs";
import http from "http";
import https from "https";
import os from "os";
import path from "path";
import zlib from "zlib";

const USER_AGENT = "ops-agent/1.0";
let stopRequested = false;
let logFilePath = "";
process.on("SIGINT", () => { stopRequested = true; });
process.on("SIGTERM", () => { stopRequested = true; });

function logLine(msg, isErr = false) {
  if (isErr) console.error(msg);
  else console.log(msg);
  if (logFilePath) {
    try { fs.appendFileSync(logFilePath, `${msg}\n`, "utf8"); } catch (_) {}
  }
}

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
  const args = { hub: "", code: "", name: "", idle: null, workdir: "", logFile: "", insecure: false };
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
    else if (a === "--log-file" && i + 1 < argv.length) { args.logFile = argv[++i]; }
    else if (a === "--insecure") { args.insecure = true; }
  }
  return args;
}

function httpJson(urlStr, { method = "GET", payload = null, token = "", timeoutMs = 35000, insecure = false } = {}) {
  return new Promise((resolve) => {
    const u = new URL(urlStr);
    const mod = u.protocol === "https:" ? https : http;
    let body = payload !== null ? Buffer.from(JSON.stringify(payload), "utf8") : null;
    const headers = {
      Accept: "application/json",
      "Accept-Encoding": "gzip",
      "User-Agent": USER_AGENT,
    };
    if (body) {
      headers["Content-Type"] = "application/json; charset=utf-8";
      if (body.length >= 2048) {
        const compressed = zlib.gzipSync(body, { level: 5 });
        if (compressed.length < body.length) {
          body = compressed;
          headers["Content-Encoding"] = "gzip";
        }
      }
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
        let buf = Buffer.concat(chunks);
        if (String(res.headers["content-encoding"] || "").toLowerCase() === "gzip" && buf.length > 0) {
          try { buf = zlib.gunzipSync(buf); } catch (_) {}
        }
        const raw = buf.toString("utf8");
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

function decodeSmartBytes(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf || ""), "utf8");
  if (b.length === 0) return "";
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch (_) {
    if (process.platform === "win32") {
      for (const enc of ["gb18030", "gbk"]) {
        try {
          return new TextDecoder(enc, { fatal: false }).decode(b);
        } catch (_) {}
      }
    }
    return b.toString("utf8");
  }
}

function truncateBuf(buf, maxBytes) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf || ""), "utf8");
  if (b.length <= maxBytes) {
    return { text: decodeSmartBytes(b), truncated: false };
  }
  const slice = b.subarray(0, maxBytes);
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(b);
    return { text: slice.toString("utf8"), truncated: true };
  } catch (_) {
    return { text: decodeSmartBytes(slice), truncated: true };
  }
}

function findPowershellBin() {
  const pathEnv = process.env.PATH || "";
  for (const name of ["pwsh.exe", "powershell.exe"]) {
    for (const dir of pathEnv.split(path.delimiter)) {
      if (!dir) continue;
      const cand = path.join(dir, name);
      if (fs.existsSync(cand)) return cand;
    }
  }
  const sysRoot = process.env.SystemRoot || "C:\\Windows";
  const fallback = path.join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  if (fs.existsSync(fallback)) return fallback;
  return "powershell.exe";
}

function buildWindowsShellArgs(cmd) {
  const wrapped = [
    "try { [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}",
    "try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}",
    "$OutputEncoding = New-Object System.Text.UTF8Encoding($false)",
    "$global:LASTEXITCODE = 0",
    cmd,
    "$__ops_ok = $?",
    "if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) { exit $global:LASTEXITCODE }",
    "if (-not $__ops_ok) { exit 1 }",
    "exit 0",
  ].join("\n");
  const encoded = Buffer.from(wrapped, "utf16le").toString("base64");
  return ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded];
}

function killProcessTree(pid) {
  if (!pid) return;
  if (process.platform === "win32") {
    try {
      spawnSync("taskkill.exe", ["/F", "/T", "/PID", String(pid)], {
        stdio: "ignore",
        timeout: 5000,
        windowsHide: true,
      });
    } catch (_) {}
  }
}

function filterTextLines(text, grepText, tailLines) {
  if (!text || (!grepText && (tailLines === null || tailLines === undefined))) return text;
  let lines = text.split(/(?<=\n)/);
  if (grepText) lines = lines.filter((ln) => ln.includes(grepText));
  if (tailLines !== null && tailLines !== undefined && tailLines > 0 && lines.length > tailLines) {
    lines = lines.slice(-tailLines);
  }
  return lines.join("");
}

function execCmd(task) {
  return new Promise((resolve) => {
    const cmd = String(task.cmd || "");
    const timeoutSec = Math.max(1, Math.min(120, parseInt(task.timeout_seconds || 30, 10)));
    const maxBytes = Math.max(512, Math.min(262144, parseInt(task.max_bytes || 32768, 10)));
    const cwd = String(task.cwd || "").trim() || undefined;
    const grepText = String(task.grep || "");
    const tailLines =
      task.tail_lines !== undefined && task.tail_lines !== null
        ? Math.max(1, Math.min(5000, parseInt(task.tail_lines, 10) || 1))
        : null;

    if (cwd && !fs.existsSync(cwd)) {
      resolve({ ok: false, exit_code: 1, error: `cwd does not exist: ${cwd}` });
      return;
    }

    const isWin = process.platform === "win32";
    const bin = isWin ? findPowershellBin() : "/bin/sh";
    const binArgs = isWin ? buildWindowsShellArgs(cmd) : ["-c", cmd];
    const maxCap = Math.max(maxBytes * 2, 1024 * 1024);

    let child;
    try {
      child = spawn(bin, binArgs, {
        cwd,
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (err) {
      resolve({ ok: false, exit_code: 1, error: err.message });
      return;
    }

    const outChunks = [];
    const errChunks = [];
    let outTotal = 0;
    let errTotal = 0;
    let capTruncated = false;
    let timedOut = false;
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    child.stdout.on("data", (chunk) => {
      if (outTotal < maxCap) {
        const keep = chunk.subarray(0, maxCap - outTotal);
        outChunks.push(keep);
        outTotal += keep.length;
        if (keep.length < chunk.length) capTruncated = true;
      } else {
        capTruncated = true;
      }
    });

    child.stderr.on("data", (chunk) => {
      if (errTotal < maxCap) {
        const keep = chunk.subarray(0, maxCap - errTotal);
        errChunks.push(keep);
        errTotal += keep.length;
        if (keep.length < chunk.length) capTruncated = true;
      } else {
        capTruncated = true;
      }
    });

    const timer = setTimeout(() => {
      timedOut = true;
      if (isWin) {
        killProcessTree(child.pid);
      }
      try { child.kill("SIGKILL"); } catch (_) {}
      setTimeout(() => {
        const out = truncateBuf(Buffer.concat(outChunks), Math.floor(maxBytes / 2));
        const err = truncateBuf(Buffer.concat(errChunks), Math.floor(maxBytes / 2));
        finish({
          ok: false,
          exit_code: 124,
          stdout: out.text,
          stderr: err.text,
          truncated: true,
          error: `command timed out after ${timeoutSec}s`,
        });
      }, 1500);
    }, timeoutSec * 1000);

    child.on("error", (err) => {
      finish({ ok: false, exit_code: 1, error: err.message });
    });

    child.on("close", (code) => {
      const outBuf = Buffer.concat(outChunks);
      const errBuf = Buffer.concat(errChunks);
      if (timedOut) {
        const out = truncateBuf(outBuf, Math.floor(maxBytes / 2));
        const err = truncateBuf(errBuf, Math.floor(maxBytes / 2));
        finish({
          ok: false,
          exit_code: 124,
          stdout: out.text,
          stderr: err.text,
          truncated: true,
          error: `command timed out after ${timeoutSec}s`,
        });
        return;
      }
      let outBufFinal = outBuf;
      let errBufFinal = errBuf;
      let filtered = false;
      if (grepText || tailLines !== null) {
        outBufFinal = Buffer.from(filterTextLines(decodeSmartBytes(outBuf), grepText, tailLines), "utf8");
        errBufFinal = Buffer.from(filterTextLines(decodeSmartBytes(errBuf), grepText, tailLines), "utf8");
        filtered = true;
      }
      const out = truncateBuf(outBufFinal, maxBytes);
      const outLen = Buffer.byteLength(out.text, "utf8");
      const rem = Math.max(256, maxBytes - outLen);
      const err = truncateBuf(errBufFinal, out.truncated ? Math.min(Math.floor(maxBytes / 2), rem) : rem);
      const exitCode = typeof code === "number" ? code : 1;
      const resObj = {
        ok: exitCode === 0,
        exit_code: exitCode,
        stdout: out.text,
        stderr: err.text,
        truncated: capTruncated || out.truncated || err.truncated,
      };
      if (filtered) resObj.filtered = true;
      finish(resObj);
    });
  });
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
    const raw = decodeSmartBytes(fs.readFileSync(filePath));
    const lines = raw.length > 0 ? raw.split(/(?<=\n)/) : [];
    const totalLines = lines.length;
    const numbered = lines.map((ln, idx) => [idx + 1, ln]);
    let selectedPairs;
    if (startLine !== null || endLine !== null) {
      const s = Math.max(1, startLine || 1) - 1;
      const e = endLine !== null ? endLine : totalLines;
      selectedPairs = numbered.slice(s, e);
      if (grepText) selectedPairs = selectedPairs.filter(([, ln]) => ln.includes(grepText));
    } else {
      const filtered = grepText ? numbered.filter(([, ln]) => ln.includes(grepText)) : numbered;
      selectedPairs = filtered.slice(-tailLines);
    }

    const selected = selectedPairs.map(([, ln]) => ln);
    const joined = selected.join("");
    const buf = Buffer.from(joined, "utf8");
    const truncated = buf.length > maxBytes;
    const content = truncated ? buf.subarray(buf.length - maxBytes).toString("utf8") : joined;
    const resObj = {
      ok: true,
      path: filePath,
      total_lines: totalLines,
      returned_lines: selected.length,
      truncated,
      content,
    };
    if (selectedPairs.length > 0) {
      resObj.start_line = selectedPairs[0][0];
      resObj.end_line = selectedPairs[selectedPairs.length - 1][0];
    }
    return resObj;
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

function patchFileTask(task) {
  const remotePath = String(task.remote_path || "").trim();
  if (!remotePath) return { ok: false, error: "remote_path is required" };
  if (!fs.existsSync(remotePath) || !fs.statSync(remotePath).isFile()) {
    return { ok: false, error: `file not found: ${remotePath}` };
  }
  const oldText = String(task.old_text || "");
  const newText = String(task.new_text || "");
  const replaceAll = Boolean(task.replace_all);
  const createBackup = Boolean(task.create_backup);
  if (!oldText) return { ok: false, error: "old_text must be non-empty" };

  let tmpPath = "";
  try {
    const origStat = fs.statSync(remotePath);
    const origBuf = fs.readFileSync(remotePath);
    const content = decodeSmartBytes(origBuf);
    const parts = content.split(oldText);
    const count = parts.length - 1;
    if (count === 0) return { ok: false, error: `old_text not found in ${remotePath}` };
    if (count > 1 && !replaceAll) {
      return {
        ok: false,
        error: `old_text matched ${count} times in ${remotePath}; provide more context or set replace_all=true`,
      };
    }
    const updated = replaceAll
      ? parts.join(newText)
      : parts[0] + newText + parts.slice(1).join(oldText);
    const replacements = replaceAll ? count : 1;
    const newBuf = Buffer.from(updated, "utf8");

    let backupPath = "";
    if (createBackup) {
      backupPath = `${remotePath}.bak`;
      fs.writeFileSync(backupPath, origBuf);
    }

    const absTarget = path.resolve(remotePath);
    const parent = path.dirname(absTarget);
    tmpPath = path.join(parent, `.${path.basename(absTarget)}.ops-patch.${process.pid}.${crypto.randomBytes(4).toString("hex")}`);
    fs.writeFileSync(tmpPath, newBuf);
    if (process.platform !== "win32") {
      try { fs.chmodSync(tmpPath, origStat.mode & 0o7777); } catch (_) {}
    }
    fs.renameSync(tmpPath, absTarget);
    tmpPath = "";

    const out = {
      ok: true,
      remote_path: remotePath,
      replacements,
      bytes_written: newBuf.length,
    };
    if (backupPath) out.backup_path = backupPath;
    return out;
  } catch (err) {
    return { ok: false, error: err.message };
  } finally {
    if (tmpPath && fs.existsSync(tmpPath)) {
      try { fs.unlinkSync(tmpPath); } catch (_) {}
    }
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

function fetchFileTask(task, { hub, agentId, agentToken, insecure = false, apiPrefix = "/api/agent" }) {
  return new Promise((resolve) => {
    const remotePath = String(task.remote_path || "").trim();
    const fileId = String(task.file_id || "").trim();
    const dlToken = String(task.download_token || "").trim();
    const expectedSha256 = String(task.sha256 || "").trim().toLowerCase();
    const chmodStr = String(task.chmod || "").trim();
    const timeoutMs = Math.max(10, Math.min(600, parseInt(task.timeout_seconds || 120, 10) || 120)) * 1000;

    if (!remotePath) return resolve({ ok: false, error: "remote_path is required" });
    if (!fileId || !dlToken) return resolve({ ok: false, error: "file_id and download_token are required" });

    const absTarget = path.resolve(remotePath);
    const parent = path.dirname(absTarget);
    let tmpPath = "";
    const cleanupTmp = () => {
      if (tmpPath) {
        try { fs.unlinkSync(tmpPath); } catch (_) {}
        tmpPath = "";
      }
    };

    try {
      fs.mkdirSync(parent, { recursive: true });
      const rand = crypto.randomBytes(4).toString("hex");
      tmpPath = path.join(parent, `.${path.basename(absTarget)}.ops-tmp.${process.pid}.${rand}`);
    } catch (err) {
      return resolve({ ok: false, error: err.message });
    }

    const qs = new URLSearchParams({ id: agentId, file_id: fileId, token: dlToken }).toString();
    const u = new URL(`${hub}${apiPrefix}/file?${qs}`);
    const mod = u.protocol === "https:" ? https : http;
    const opts = {
      protocol: u.protocol,
      hostname: u.hostname,
      port: u.port || (u.protocol === "https:" ? 443 : 80),
      path: `${u.pathname}${u.search}`,
      method: "GET",
      headers: {
        "User-Agent": USER_AGENT,
        Authorization: `Bearer ${agentToken}`,
      },
      timeout: timeoutMs,
    };
    if (u.protocol === "https:" && insecure) {
      opts.rejectUnauthorized = false;
    }

    let settled = false;
    const finish = (resObj) => {
      if (settled) return;
      settled = true;
      if (!resObj.ok) cleanupTmp();
      resolve(resObj);
    };

    const req = mod.request(opts, (res) => {
      if ((res.statusCode || 0) !== 200) {
        const errChunks = [];
        res.on("data", (c) => errChunks.push(c));
        res.on("end", () => {
          const errText = Buffer.concat(errChunks).toString("utf8").trim();
          finish({ ok: false, error: `HTTP ${res.statusCode || 0}: ${errText || "download failed"}` });
        });
        return;
      }

      const hasher = crypto.createHash("sha256");
      let totalBytes = 0;
      const ws = fs.createWriteStream(tmpPath);

      res.on("data", (chunk) => {
        hasher.update(chunk);
        totalBytes += chunk.length;
      });
      res.on("error", (err) => {
        ws.destroy();
        finish({ ok: false, error: err.message });
      });
      ws.on("error", (err) => {
        res.destroy();
        finish({ ok: false, error: err.message });
      });
      ws.on("finish", () => {
        try {
          const actualSha256 = hasher.digest("hex");
          if (expectedSha256 && actualSha256 !== expectedSha256) {
            return finish({
              ok: false,
              error: `sha256 mismatch: expected ${expectedSha256}, got ${actualSha256}`,
            });
          }
          if (chmodStr && process.platform !== "win32") {
            fs.chmodSync(tmpPath, parseInt(chmodStr, 8));
          }
          fs.renameSync(tmpPath, absTarget);
          tmpPath = "";
          finish({
            ok: true,
            remote_path: remotePath,
            bytes_written: totalBytes,
            sha256: actualSha256,
          });
        } catch (err) {
          finish({ ok: false, error: err.message });
        }
      });

      res.pipe(ws);
    });

    req.on("timeout", () => {
      req.destroy(new Error("download timeout"));
    });
    req.on("error", (err) => {
      finish({ ok: false, error: err.message });
    });
    req.end();
  });
}

function pushFileTask(task, { hub, agentId, agentToken, insecure, apiPrefix = "/api/agent" }) {
  return new Promise((resolve) => {
    const remotePath = String(task.remote_path || "").trim();
    const grantId = String(task.grant_id || "").trim();
    const upToken = String(task.upload_token || "").trim();
    const timeoutMs = Math.max(10, Math.min(600, parseInt(task.timeout_seconds || 120, 10) || 120)) * 1000;
    const maxBytes = parseInt(task.max_bytes || 0, 10) || 0;

    if (!remotePath) return resolve({ ok: false, error: "remote_path is required" });
    if (!grantId || !upToken) return resolve({ ok: false, error: "grant_id and upload_token are required" });

    let st;
    try {
      st = fs.statSync(remotePath);
      if (!st.isFile()) return resolve({ ok: false, error: `not a regular file: ${remotePath}` });
    } catch (_) {
      return resolve({ ok: false, error: `file not found: ${remotePath}` });
    }
    const fileSize = st.size;
    if (maxBytes > 0 && fileSize > maxBytes) {
      return resolve({ ok: false, error: `file too large (${fileSize} bytes, limit ${maxBytes} bytes)` });
    }

    const qs = new URLSearchParams({ id: agentId, grant_id: grantId, token: upToken }).toString();
    const u = new URL(`${hub}${apiPrefix}/upload_file?${qs}`);
    const mod = u.protocol === "https:" ? https : http;
    const opts = {
      protocol: u.protocol,
      hostname: u.hostname,
      port: u.port || (u.protocol === "https:" ? 443 : 80),
      path: `${u.pathname}${u.search}`,
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(fileSize),
        "User-Agent": USER_AGENT,
        Accept: "application/json",
        Authorization: `Bearer ${agentToken}`,
      },
      timeout: timeoutMs,
    };
    if (u.protocol === "https:" && insecure) {
      opts.rejectUnauthorized = false;
    }

    let settled = false;
    const finish = (resObj) => {
      if (settled) return;
      settled = true;
      resolve(resObj);
    };

    const hasher = crypto.createHash("sha256");
    let totalSent = 0;

    const req = mod.request(opts, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8").trim();
        let data = null;
        try {
          data = raw ? JSON.parse(raw) : null;
        } catch (_) {
          data = null;
        }
        if ((res.statusCode || 0) !== 200 || !data || !data.ok) {
          const msg = extractErrorMessage(data, raw || `HTTP ${res.statusCode || 0}`);
          return finish({ ok: false, error: `HTTP ${res.statusCode || 0}: ${msg}` });
        }
        const actualSha256 = hasher.digest("hex");
        const hubSha256 = String(data.sha256 || "").trim().toLowerCase();
        if (hubSha256 && hubSha256 !== actualSha256) {
          return finish({
            ok: false,
            error: `sha256 mismatch: local ${actualSha256}, hub ${hubSha256}`,
          });
        }
        finish({
          ok: true,
          remote_path: remotePath,
          bytes_sent: totalSent,
          sha256: actualSha256,
        });
      });
    });

    req.on("timeout", () => {
      req.destroy(new Error("upload timeout"));
    });
    req.on("error", (err) => {
      finish({ ok: false, error: err.message });
    });

    const rs = fs.createReadStream(remotePath, { highWaterMark: 65536 });
    rs.on("data", (chunk) => {
      hasher.update(chunk);
      totalSent += chunk.length;
    });
    rs.on("error", (err) => {
      req.destroy(err);
      finish({ ok: false, error: err.message });
    });
    rs.pipe(req);
  });
}

function isLoopbackHost(hubUrl) {
  try {
    const h = (new URL(hubUrl).hostname || "").toLowerCase();
    return h === "localhost" || h === "127.0.0.1" || h === "::1" || h.startsWith("127.");
  } catch (_) {
    return false;
  }
}

function isLanIPv4(ip, allowLoopback) {
  const parts = String(ip || "").split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 127) return !!allowLoopback;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function detectLanIps(hubUrl) {
  const allowLoopback = isLoopbackHost(hubUrl);
  const found = [];
  const seen = new Set();
  const add = (ip) => {
    if (!isLanIPv4(ip, allowLoopback)) return;
    if (!seen.has(ip)) {
      seen.add(ip);
      found.push(ip);
    }
  };
  try {
    const ifaces = os.networkInterfaces() || {};
    for (const entries of Object.values(ifaces)) {
      for (const item of entries || []) {
        const fam = typeof item.family === "number" ? (item.family === 4 ? "IPv4" : "") : String(item.family || "");
        if (fam !== "IPv4") continue;
        if (item.internal && !allowLoopback) continue;
        add(item.address);
      }
    }
  } catch (_) {}
  if (allowLoopback) add("127.0.0.1");
  return found.slice(0, 8);
}

async function executeStandardTask(action, task, ctx) {
  if (action === "exec_cmd") return await execCmd(task);
  if (action === "read_file") return readFileTask(task);
  if (action === "patch_file") return patchFileTask(task);
  if (action === "upload_file") return uploadFileTask(task);
  if (action === "fetch_file") return await fetchFileTask(task, ctx);
  if (action === "push_file") return await pushFileTask(task, ctx);
  return { ok: false, error: `unsupported action: ${action}` };
}

function cleanupWorkdir(workdir) {
  if (!workdir) return;
  try {
    const abs = path.resolve(workdir);
    if (path.basename(abs).startsWith("ops-agent-") && fs.existsSync(abs)) {
      fs.rmSync(abs, { recursive: true, force: true });
      if (process.platform === "win32" && fs.existsSync(abs)) {
        const child = spawn(
          "cmd.exe",
          ["/d", "/c", `ping -n 3 127.0.0.1 >nul & rmdir /s /q "${abs}"`],
          { detached: true, stdio: "ignore", windowsHide: true }
        );
        child.unref();
      }
    }
  } catch (_) {}
}

function sleepMs(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  logFilePath = (args.logFile || "").trim();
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
    lan_ips: detectLanIps(hub),
    direct_capable: true,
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
    logLine(`REGISTER_FAILED status=${reg.status} error=${errMsg}`, true);
    process.exit(1);
  }

  const { agent_id, agent_token, target_name, idle_minutes } = reg.data;
  const rawIdle = idle_minutes !== undefined && idle_minutes !== null
    ? Number(idle_minutes)
    : (args.idle !== null ? args.idle : 30);
  const idleMin = Number.isFinite(rawIdle) ? rawIdle : 30;
  const idleMs = idleMin <= 0 ? 0 : Math.max(60, idleMin * 60) * 1000;
  const idleLabel = idleMs <= 0 ? "never" : `${idleMin}m`;
  logLine(`REGISTERED target=${target_name} id=${agent_id} runtime=${regPayload.runtime} idle=${idleLabel}`);

  let lastTaskAt = Date.now();
  let consecutiveErrors = 0;
  let directGen = 0;

  async function runDirectLoop(gen, directUrl, directToken, leaseSec) {
    let directLastAt = Date.now();
    let directErrs = 0;
    const leaseMs = leaseSec * 1000;
    while (!stopRequested && directGen === gen) {
      if (leaseMs > 0 && Date.now() - directLastAt >= leaseMs) {
        logLine(`LAN_DIRECT_IDLE_CLOSED url=${directUrl}`);
        break;
      }
      const dpoll = await httpJson(
        `${directUrl}/api/direct/poll?id=${encodeURIComponent(agent_id)}&wait=25`,
        {
          method: "GET",
          token: directToken,
          timeoutMs: 35000,
          insecure: args.insecure,
        }
      );
      if (stopRequested || directGen !== gen) break;
      if (dpoll.status === 204) {
        directErrs = 0;
        continue;
      }
      if (dpoll.status === 401 || dpoll.status === 410) {
        logLine(`LAN_DIRECT_CLOSED status=${dpoll.status}`);
        break;
      }
      if (dpoll.status !== 200 || !dpoll.data || typeof dpoll.data !== "object") {
        directErrs += 1;
        if (directErrs >= 3) {
          logLine(`LAN_DIRECT_LOST url=${directUrl}`);
          break;
        }
        await sleepMs(Math.min(2000, directErrs * 500));
        continue;
      }
      directErrs = 0;
      const dtask = dpoll.data.task;
      if (!dtask || typeof dtask !== "object") continue;
      directLastAt = Date.now();
      lastTaskAt = Date.now();
      const dtaskId = String(dtask.task_id || "");
      const daction = String(dtask.action || "");
      if (daction === "direct_close") {
        logLine("LAN_DIRECT_CLOSED_BY_BRIDGE");
        break;
      }
      const dresult = await executeStandardTask(daction, dtask, {
        hub: directUrl,
        agentId: agent_id,
        agentToken: directToken,
        insecure: args.insecure,
        apiPrefix: "/api/direct",
      });
      await httpJson(`${directUrl}/api/direct/result`, {
        method: "POST",
        payload: { agent_id, task_id: dtaskId, result: dresult },
        token: directToken,
        timeoutMs: 20000,
        insecure: args.insecure,
      });
    }
  }

  async function handleConnectDirect(task) {
    const rawUrls = Array.isArray(task.direct_urls) ? task.direct_urls : [];
    const directToken = String(task.direct_token || "").trim();
    const leaseSec = Math.max(30, Math.min(1800, parseInt(task.lease_seconds || 300, 10) || 300));
    const probeMs = Math.max(300, Math.min(5000, parseInt(task.probe_timeout_ms || 1200, 10) || 1200));
    if (!rawUrls.length || !directToken) {
      return { ok: false, error: "invalid connect_direct parameters" };
    }
    let matchedUrl = "";
    const tried = [];
    for (const item of rawUrls.slice(0, 8)) {
      const cand = String(item || "").trim().replace(/\/+$/, "");
      if (!cand) continue;
      tried.push(cand);
      const res = await httpJson(`${cand}/api/direct/hello`, {
        method: "POST",
        payload: { agent_id },
        token: directToken,
        timeoutMs: probeMs,
        insecure: args.insecure,
      });
      if (res.status === 200 && res.data && res.data.ok) {
        matchedUrl = cand;
        break;
      }
    }
    if (!matchedUrl) {
      return { ok: false, error: "direct_unreachable", tried };
    }
    directGen += 1;
    const myGen = directGen;
    logLine(`LAN_DIRECT_CONNECTED url=${matchedUrl} lease=${leaseSec}s`);
    runDirectLoop(myGen, matchedUrl, directToken, leaseSec).catch(() => {});
    return { ok: true, direct_url: matchedUrl };
  }

  try {
    while (!stopRequested) {
      if (idleMs > 0 && Date.now() - lastTaskAt >= idleMs) {
        logLine(`IDLE_TIMEOUT exiting after ${Math.floor(idleMs / 1000)}s`);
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
        logLine(`DISCONNECTED status=${poll.status}`);
        break;
      }
      if (poll.status !== 200 || !poll.data || typeof poll.data !== "object") {
        consecutiveErrors += 1;
        if (idleMs > 0 && consecutiveErrors >= 12) {
          logLine("TOO_MANY_POLL_ERRORS exiting", true);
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
        directGen += 1;
        await httpJson(`${hub}/api/agent/result?proto=json`, {
          method: "POST",
          payload: { agent_id, task_id: taskId, result: { ok: true, stopping: true } },
          token: agent_token,
          timeoutMs: 10000,
          insecure: args.insecure,
        });
        logLine("SHUTDOWN_BY_HUB exiting");
        break;
      } else if (action === "connect_direct") {
        result = await handleConnectDirect(task);
      } else if (action === "direct_close") {
        directGen += 1;
        result = { ok: true };
      } else {
        result = await executeStandardTask(action, task, {
          hub,
          agentId: agent_id,
          agentToken: agent_token,
          insecure: args.insecure,
          apiPrefix: "/api/agent",
        });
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
    directGen += 1;
    cleanupWorkdir(args.workdir);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
