# Ops MCP Hub

面向 **TKE 临时容器 + Linux 服务器** 的零依赖运维接入中枢：在服务器上启动 `hub.py`，本地 **Antigravity / WorkBuddy** 固定连一次 MCP 即可；每次 TKE 构建出新容器，只需贴一行 `wget` 命令，10 秒内自动完成注册并按服务名接管上线，排障结束自动退出并清理 `/tmp` 目录。

## 目录结构

```text
D:\tools\mcp_hub\
├── hub.py                     # 零依赖 MCP Hub 服务端（Python 3.10+ 标准库）
├── mcp_stdio_bridge.py        # 本地 Stdio -> Streamable HTTP 桥接脚本
├── agents/
│   ├── join.sh                # 一键接入入口脚本（自动选 python3/node/sh）
│   ├── agent.py               # Python 3.7+ 远程 Agent（标准库）
│   ├── agent.mjs              # Node.js 14+ 远程 Agent（内置模块）
│   └── agent.sh               # POSIX /bin/sh + curl/wget 兜底 Agent
├── deploy/
│   ├── deploy_server.sh       # Linux 一键安装/注册 systemd 服务脚本
│   ├── setup_tls.sh           # 原生 TLS 傻瓜式交互配置向导（自签 / Cloudflare 源证书）
│   ├── update_server.sh       # 基于 GitHub Release 的命令行一键更新脚本
│   ├── Caddyfile.example      # Caddy 自动 HTTPS 反代模板
│   ├── nginx.conf.example     # Nginx HTTPS 反代模板（已关闭缓冲）
│   └── Dockerfile             # 可选容器化部署模板
├── web/
│   └── index.html             # 内置 Web 运维控制台（接入码续期 / 一键更新）
├── configs/
│   ├── antigravity_mcp.json   # Antigravity MCP 配置模板
│   └── workbuddy_mcp.json     # WorkBuddy MCP 配置模板
└── tests/
    └── test_e2e.py            # 本地端到端测试套件
```

---

## 第一步：在阿里云韩国服务器部署 Hub

> **安全组提醒**：如果直接走 HTTP 测试，请在阿里云安全组放行 `8787/TCP`；如果走域名 HTTPS（推荐），只需放行 `80/TCP` 与 `443/TCP`，`8787` 仅监听本机。

### 方式 1：1 分钟快速启动（开发测试）

把 `D:\tools\mcp_hub` 上传到服务器（例如 `/opt/mcp_hub`），执行：

```bash
cd /opt/mcp_hub
bash deploy/deploy_server.sh
```

脚本会自动检测 `python3`，并在 `/etc/ops-mcp-hub.env` 中生成随机 `MCP_HUB_TOKEN`，随后注册并启动 `ops-mcp-hub` systemd 服务，最后打印：
- `MCP_HUB_PORT`
- `MCP_HUB_TOKEN`（复制它用于本地 Antigravity / WorkBuddy 配置）
- `/health` 健康检查结果

也可以手动前台测试运行：

```bash
python3 hub.py --port 8787 --public-url http://<你的韩国服务器公网IP>:8787
```

### 方式 2：挂载域名 + HTTPS（反向代理模式）

将域名（如 `ops.example.com`）解析到韩国服务器后：
- **Caddy**：参考 [Caddyfile.example](deploy/Caddyfile.example) 自动申请证书；
- **Nginx**：参考 [nginx.conf.example](deploy/nginx.conf.example)，**务必保留 `proxy_buffering off` 和 `proxy_read_timeout 120s`**，否则长轮询和 SSE 会被缓冲卡住；
- 在 `/etc/ops-mcp-hub.env` 中设置 `MCP_HUB_PUBLIC_URL=https://ops.example.com` 后重启服务：

```bash
systemctl restart ops-mcp-hub
```

### 方式 3：原生 TLS 直连（适配 Cloudflare CDN 2096 等非标端口，无需 Nginx/Caddy）

如果域名接入了 **Cloudflare CDN（开启小黄云代理）** 并希望直接通过 Cloudflare 支持的 HTTPS 端口（`443 / 2053 / 2083 / 2087 / 2096 / 8443`）访问，例如 `https://ops.example.com:2096/`：

#### 傻瓜式配置方式 A：一行开启自动自签证书（零手动申请，适配 Cloudflare `Full` 模式）

直接运行交互向导或一行命令，Hub 会自动生成并持久化 10 年期自签证书（重启自动复用）：

```bash
# 方式 1：交互式向导（按提示选 1 或 2 即可）
bash /opt/ops-mcp-hub/deploy/setup_tls.sh

# 方式 2：非交互一行配置并重启 systemd 服务
bash /opt/ops-mcp-hub/deploy/setup_tls.sh --self-signed --domain ops.example.com --port 2096

# 方式 3：首次安装时直接一行开启
PORT=2096 PUBLIC_URL=https://ops.example.com:2096 TLS_SELF_SIGNED=1 bash deploy/deploy_server.sh

# 方式 4：前台手动测试运行
python3 hub.py --port 2096 --tls-self-signed --public-url https://ops.example.com:2096
```

然后在 Cloudflare **SSL/TLS → 概述** 中设为 **完全（Full）**，放行服务器 `2096/TCP` 即可立即访问。

#### 傻瓜式配置方式 B：粘贴 Cloudflare 源服务器证书（适配 Cloudflare `Full (strict)`，15 年有效）

运行 `bash /opt/ops-mcp-hub/deploy/setup_tls.sh`，选择 **`2) 粘贴 Cloudflare 源服务器证书`**，按提示粘贴证书和私钥，脚本会自动校验匹配、写入权限与 `/etc/ops-mcp-hub.env` 并重启服务。

> 若需手动配置 `/etc/ops-mcp-hub.env`，可设置 `MCP_HUB_TLS_CERT`、`MCP_HUB_TLS_KEY`（单 PEM 合并文件时可省略）以及可选的 `MCP_HUB_TLS_CLIENT_CA`（Cloudflare Authenticated Origin Pulls mTLS）。原生 TLS 强制最低版本 TLS 1.2，握手在工作线程内异步执行并带 15 秒超时，不会阻塞主监听线程。

---

## 第二步：配置本地 Antigravity 与 WorkBuddy（只需配一次）

1. **Antigravity**：参考 [antigravity_mcp.json](configs/antigravity_mcp.json)
   - 推荐直接用 `ops-hub-http`（Streamable HTTP：`https://你的域名或IP/mcp` + `Authorization: Bearer <TOKEN>`）；
   - 如果客户端版本只支持 Stdio，改用 `ops-hub-stdio`，通过本地 `mcp_stdio_bridge.py` 转发。
2. **WorkBuddy**：参考 [workbuddy_mcp.json](configs/workbuddy_mcp.json)
   - 同时支持 Streamable HTTP（`/mcp`）、Legacy SSE（`/sse?token=<TOKEN>`）与 Stdio 桥接。

> 注意：把两份配置里你不需要的那一种传输方式删掉即可，避免同一个 Hub 挂载重复工具。

---

## 第三步：TKE 新容器日常接入流程

1. 在 Antigravity 或 WorkBuddy 里直接对 Agent 说：
   > “帮我生成一个接入命令”
   Agent 会调用 `create_join_command` 工具，返回一条有效期 10 分钟的一次性命令，例如：
   ```sh
   wget -qO- https://ops.example.com/join.sh | sh -s -- --code 482915
   ```
   （如果容器没有 `wget` 只有 `curl`，返回结果里也会同步给出 `curl -fsSL ...` 命令。）

2. 登录进 TKE 新容器终端，粘贴执行。
   - **自动匹配服务名**：若 Pod 名为 `order-api-7f8b9c6d4-xk2p9`，Hub 会自动剥离 K8s 随机后缀，注册为逻辑名 `order-api`；若旧容器已离线，新容器直接无缝顶替 `order-api`。
   - **多副本并发**：若同时有两个活跃副本连上来，第二个会自动命名为 `order-api-2`（或手动加 `--name order-api-canary`）。

3. 直接让 Antigravity / WorkBuddy 开始排障或部署：
   - `list_targets`：查看当前在线目标
   - `exec_cmd`：执行排查命令（默认 32KB 输出截断、30s 超时）
   - `read_file`：按 `tail_lines` / 行号 / `grep` 查看日志
   - `upload_file`：上传临时诊断脚本或热修配置
   - `renew_join_code`：为未使用且未撤销的接入码续期（默认每次延长 30 分钟，支持已过期的闲置接入码复活）
   - `check_hub_update`：检查 GitHub Release 是否有新版本
   - `disconnect_target`：排障结束，一键让容器内 Agent 退出并删除 `/tmp/ops-agent-*`

---

## 第四步：接入码续期与一键更新

### 1. 接入码续期（每次 +30 分钟）
- **Web 控制台**：在「接入码管理」列表中点击对应接入码的 **`续期 +30m`** 按钮，可对可用或已过期（未使用且未撤销）的接入码延长 30 分钟有效期。
- **MCP 工具**：调用 `renew_join_code`（默认 `extend_minutes=30`）。
- **HTTP API**：`POST /api/admin/codes/renew`，请求体 `{"code": "482915", "extend_minutes": 30}`。

### 2. 根据 GitHub Release 一键更新
默认检测仓库 `Jeanbin/mcp_hub`（可通过 `--github-repo` 或环境变量 `MCP_HUB_GITHUB_REPO` 覆盖）：

- **Web 控制台一键更新**：进入顶部「系统更新」标签页，点击「检查最新版本」后，点击「一键更新并重启」，Hub 会自动下载对应 Release 压缩包、校验语法、备份旧文件到 `.update_backup/` 并重启服务。
- **Python CLI 更新**：
  ```bash
  python3 /opt/ops-mcp-hub/hub.py --check-update
  python3 /opt/ops-mcp-hub/hub.py --update
  # 或指定版本
  python3 /opt/ops-mcp-hub/hub.py --update --target-version v0.2.0
  ```
- **Linux 一键脚本更新**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/update_server.sh | bash
  ```

---

## 安全与共享 TKE 集群注意事项

1. **一次性短期接入码**：`--code` 默认 10 分钟过期且用完即废（`max_uses=1`），不在容器里留下永久密钥。
2. **空闲自动退出并自清理**：远程 Agent 默认 30 分钟无任务自动退出，并清理 `/tmp/ops-agent-*` 临时目录。
3. **默认只读模式与控制台实时切换**：Hub 默认以只读模式启动（仅放行只读诊断命令并禁用 `upload_file`；`MCP_HUB_READONLY=0` 或 `--readwrite` 可直接以读写模式启动）。需要写操作时，可在 Web 控制台顶部一键开启「读写模式」（支持 15/30/60 分钟后自动回落只读），AI 侧不暴露模式切换工具。在「目标主机 / 容器」页面可实时查看每个在线目标的空闲退出剩余时间倒计时。
4. **共享集群合规提醒**：公网外连可能触发腾讯云主机安全（CWP）或企业网络审计告警，建议仅在开发/测试环境按需临时拉起，或提前向运维报备中转域名/IP。

---

## 本地运行测试

```bash
python -m unittest tests/test_e2e.py -v
```
