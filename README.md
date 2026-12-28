# Ops MCP Hub

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE) | **中文** | [English](README_en.md)

面向 **TKE 临时容器 + Linux 服务器 + Windows 主机** 的零依赖运维接入中枢：在服务器上启动 `hub.py`，本地 **Antigravity / WorkBuddy** 固定连一次 MCP 即可；每次新容器、Linux 服务器或 Windows 主机需要排查时，只需贴一行命令，10 秒内自动完成注册上线，排障结束自动退出并清理临时工作目录。

## 目录结构

```text
D:\tools\mcp_hub\
├── hub.py                     # 零依赖 MCP Hub 服务端（Python 3.10+ 标准库）
├── mcp_stdio_bridge.py        # 本地 Stdio -> Streamable HTTP 桥接脚本
├── agents/
│   ├── join.sh                # Linux 一键接入入口脚本（自动选 python3/node/sh）
│   ├── join.ps1               # Windows 一键接入入口脚本（自动选 python/node/powershell）
│   ├── agent.py               # Python 3.7+ 远程 Agent（标准库，支持 Linux/Windows）
│   ├── agent.mjs              # Node.js 14+ 远程 Agent（内置模块，支持 Linux/Windows）
│   ├── agent.sh               # Linux POSIX /bin/sh + curl/wget 兜底 Agent
│   └── agent.ps1              # Windows 纯 PowerShell 5.1/7 零依赖兜底 Agent
├── deploy/
│   ├── install.sh                  # 无参数交互式一键安装脚本（支持 curl | bash 与 CF 隧道全流程）
│   ├── deploy_server.sh            # Linux 一键安装/注册 systemd 服务脚本
│   ├── setup_tls.sh                # 原生 TLS 傻瓜式交互配置向导（自签 / Cloudflare 源证书）
│   ├── setup_cf_tunnel.sh          # Cloudflare Tunnel 傻瓜式配置向导（Token / 浏览器授权 / Quick）
│   ├── update_server.sh            # 基于 GitHub Release 的命令行一键更新脚本
│   ├── Caddyfile.example           # Caddy 自动 HTTPS 反代模板
│   ├── nginx.conf.example          # Nginx HTTPS 反代模板（已关闭缓冲）
│   ├── Dockerfile                  # 可选容器化部署模板
│   └── docker-compose.cf-tunnel.yml # 无公网 IP Docker + cloudflared 组合部署模板
├── web/
│   └── index.html                  # 内置 Web 运维控制台（接入码续期 / CF 隧道状态 / 一键更新）
├── configs/
│   ├── antigravity_mcp.json   # Antigravity MCP 配置模板
│   └── workbuddy_mcp.json     # WorkBuddy MCP 配置模板
├── tests/
│   └── test_e2e.py            # 本地端到端测试套件
├── README.md                  # 中文说明文档
├── README_en.md               # English documentation
└── LICENSE                    # Apache License 2.0 开源协议
```

---

## 第一步：部署 Hub 服务端

### 方式 0：无参数交互式一键安装（最省事，推荐首选）

无论是**没有公网 IP 的内网机器**（Cloudflare 隧道），还是**有公网 IP 的云服务器**，直接贴这一行回车，按屏幕数字选择即可自动完成安装、配置隧道并打印控制台地址与 Token：

```bash
# 远程一键安装（无需提前 git clone）
curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash

# 或在已下载的仓库目录里直接运行
bash deploy/install.sh
```

交互菜单支持 4 种模式：
1. **固定域名 Cloudflare 隧道（粘贴 Token，最推荐）** — 只需粘贴 Token，自动从 Cloudflare 后台路由识别固定域名，无需手填域名；
2. **固定域名 Cloudflare 隧道（浏览器点一下授权，免进后台）** — 只需输入域名，在手机/电脑浏览器点一下授权，脚本自动建隧道、配 DNS 解析并启动；
3. **临时免费 Cloudflare 隧道** — 免账号免域名，0 配置生成 `https://*.trycloudflare.com`；
4. **普通部署** — 直接监听端口（适合已有公网 IP 的机器）。

> **安全组提醒**：如果走 Cloudflare 隧道，**无需公网 IP，也无需开放任何入站端口**（本地仅监听 `127.0.0.1`）；如果直接走 HTTP 测试，请在安全组放行 `8787/TCP`；如果走域名 HTTPS 反代，放行 `80/TCP` 与 `443/TCP`。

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

### 方式 4：Cloudflare Tunnel 内网穿透（无需公网 IP / 无需开放任何入站端口）

如果 Hub 部署在**内网机器、家庭服务器、NAT VPS 或公司办公机**等没有公网 IP 的环境，可直接通过内置的 **Cloudflare Tunnel（`cloudflared`）** 主动出站打通公网 HTTPS，本地仅监听 `127.0.0.1` 即可安全对外提供控制台、MCP 与远程 Agent 接入服务。

> 最省事的做法是直接运行 `curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash`（或已安装后运行 `bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh`），按菜单选 1/2/3 即可。如需命令行非交互参数，可使用下方方式：

#### 方式 A：固定域名 Named Tunnel（Cloudflare Zero Trust Token，生产推荐）

1. 登录 [Cloudflare Zero Trust](https://one.dash.cloudflare.com/) → **Networks → Tunnels → Create a tunnel（Cloudflared）**。
2. 复制安装页提供的 **Tunnel Token**（以 `eyJ...` 开头；直接粘贴整段 `cloudflared service install eyJ...` 也可自动提取）。
3. 在 **Public Hostname** 添加你的域名（例如 `ops.example.com`），回源 Service 填 **`HTTP` → `127.0.0.1:8787`**。
4. 在服务器上运行向导或一行命令（**连 `--domain` 都可省略**，`hub.py` 会自动从 `cloudflared` 拉回的路由配置识别固定域名）：

```bash
# 方式 1：无参数交互式向导（自动安装 cloudflared 并引导配置）
bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh

# 方式 2：单参数一行配置并重启 systemd 服务
bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh --token "<你的Tunnel_Token>" --protocol http2

# 方式 3：全新机器一行安装 + 配置
curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash -s -- --cf-token "<你的Tunnel_Token>"

# 方式 4：前台手动运行（Token 通过 TUNNEL_TOKEN 环境变量注入，不暴露在 ps 命令行）
MCP_HUB_HOST=127.0.0.1 MCP_HUB_CF_TUNNEL=token MCP_HUB_CF_TUNNEL_PROTOCOL=http2 \
  MCP_HUB_CF_TUNNEL_TOKEN="<你的Tunnel_Token>" python3 hub.py
```

#### 方式 B：浏览器一键授权固定域名（免进 Zero Trust 后台，自动建隧道 + 自动配 DNS）

只需输入你的域名（已托管在 Cloudflare），终端弹出官方链接后在电脑或手机浏览器点一下 **Authorize**，脚本自动完成创建隧道、写入 DNS CNAME、生成本地 `config.yml` 并启动服务：

```bash
# 交互式安装向导里选 2，或直接一行执行：
bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh --auto-login ops.example.com --protocol http2

# 或全新机器一键安装：
curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash -s -- --cf-domain ops.example.com
```

#### 方式 C：临时免费 Quick 隧道（零账号零域名，即开即用）

无需注册 Cloudflare 账号或准备域名，`hub.py` 启动后会自动托管 `cloudflared` 并捕获分配的 `https://*.trycloudflare.com` 公网地址，自动注入到 `/join.sh`、接入命令及 Web 控制台 MCP 配置模板中：

```bash
# 方式 1：全新机器一行安装并直接输出公网地址与 Token
curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash -s -- --cf-quick

# 方式 2：命令行前台一行启动（需已安装 cloudflared）
python3 hub.py --host 127.0.0.1 --cf-tunnel quick --cf-tunnel-protocol http2

# 方式 3：已安装 Hub 后通过向导启用
bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh --quick --protocol http2
```

> **提示**：Quick 隧道每次重启会分配新的随机 `*.trycloudflare.com` 域名，适合临时排障或快速体验；长期部署请使用方式 A 或方式 B。

#### 方式 D：Docker Compose 零端口部署

直接参考 [docker-compose.cf-tunnel.yml](deploy/docker-compose.cf-tunnel.yml)（Cloudflare Public Hostname 回源填 `http://ops-mcp-hub:8787`，宿主机无需映射任何端口）：

```bash
# 固定域名 Token 模式
MCP_HUB_TOKEN=$(openssl rand -hex 16) \
MCP_HUB_PUBLIC_URL=https://ops.example.com \
CF_TUNNEL_TOKEN="<你的Tunnel_Token>" \
CF_TUNNEL_PROTOCOL=http2 \
docker compose -f deploy/docker-compose.cf-tunnel.yml up -d

# 或临时 Quick 隧道模式（查看 cloudflared-quick 日志获取公网 URL）
MCP_HUB_TOKEN=$(openssl rand -hex 16) \
CF_TUNNEL_PROTOCOL=http2 \
docker compose -f deploy/docker-compose.cf-tunnel.yml --profile quick up -d ops-mcp-hub cloudflared-quick
```

> **网络与控制台提示**：
> - 中国大陆或企业内网若限制 UDP/7844（QUIC），请务必设置 `--cf-tunnel-protocol http2`（或 `MCP_HUB_CF_TUNNEL_PROTOCOL=http2`），改走纯 TCP/443 出站；如遇双栈问题可同时设置 `MCP_HUB_CF_TUNNEL_EDGE_IP_VERSION=4`。
> - 启用后，Web 控制台顶部会显示 `CF Tunnel` 实时状态徽章，进入「**Cloudflare 隧道**」标签页可查看公网地址、协议/边缘节点、自动脱敏后的 `cloudflared` 运行日志，并支持一键重连（Token 与核心参数仅在服务端向导或 `.env` 中维护，不经 HTTP 暴露）。

---

## 第二步：配置本地 Antigravity 与 WorkBuddy（只需配一次）

1. **Antigravity**：参考 [antigravity_mcp.json](configs/antigravity_mcp.json)
   - **强烈推荐使用 `ops-hub-stdio`**（通过本地 `mcp_stdio_bridge.py` 转发）：自动解锁多项省上下文优化——超大/超长单行 `exec_cmd`/`read_file` 输出自动落盘（仅返头尾摘要、错误行统计与本地路径）、全链路去 JSON 转义并深度清洗 `exec_cmd` 终端噪声（ANSI/退格/行尾空格/进度条/连续重复行）、精简参数级 Schema 与 `list_targets`/`create_join_command` 输出、透明 HTTP `gzip` 传输，以及零上下文双向流式传输（`upload_local_file` / `download_remote_file`）；
   - 如无本地 Python 环境，也可改用 Streamable HTTP 直连（推荐加 `?compact=1` 或 Header `X-Ops-Compact: 1` 开启服务端去转义精简：`serverUrl: https://你的域名或IP/mcp?compact=1` + `Authorization: Bearer <TOKEN>`）。
2. **WorkBuddy**：参考 [workbuddy_mcp.json](configs/workbuddy_mcp.json)
   - 同样推荐仅配置 `ops-hub-stdio`；如确需直连，可改用 Streamable HTTP（`/mcp?compact=1`）或 Legacy SSE（`/sse?token=<TOKEN>&compact=1`）。

> **重要**：客户端里只保留 **一种** 接入方式（推荐仅留 `ops-hub-stdio`），切勿同时挂载 `ops-hub-http` 与 `ops-hub-stdio`，否则会重复占用双倍工具 Schema 上下文。
> Bridge 可选参数：`--spill-bytes <N>`（覆盖落盘阈值，`0` 为关闭；默认 `exec_cmd` 6KB / `read_file` 10KB）、`--tools-profile core|full`（`core` 仅暴露 9 个高频运维工具，进一步降低每轮 Schema 占用）、`--output-dir <DIR>`、`--download-dir <DIR>`、`--all-tools`（显示全部工具）、`--raw`（关闭重写与落盘，原样透传 Hub JSON）。
>
> **同网直连加速（LAN Direct Bypass，默认开启）**：固定云服务器部署 `hub.py` 时，若目标主机（Python / Node / PowerShell Agent）与本机 Bridge 处于同一局域网（同公网出口 IP、同 `/24` 私网段或命中的 `--lan-direct-subnets`），Hub 会自动撮合目标反向直连本机 Bridge，实现 `exec_cmd` / `read_file` / `patch_file` / `upload_file` 与大文件 `upload_local_file` / `download_remote_file` 全链路走局域网直传（不占云服务器带宽，审计日志与 Bridge 日志均会标明 `lan_direct`；写操作仍经云端 Hub 权威校验只读模式与 Profile 守卫，并异步回传审计日志）；跨网或内网不可达时自动静音回落云端 Hub 中转。
> - Bridge 相关参数：`--lan-direct-port 18787`（固定监听端口，便于 Windows 防火墙放行一次）、`--lan-direct-host <本机内网IP>`（多网卡时手动指定）、`--lan-direct-subnets "10.0.0.0/8,172.16.0.0/12"`（跨网段互通企业内网）、`--no-lan-direct`（强制全部走 Hub 中转）。
> - Windows 本机一次性放行内网端口示例（管理员 PowerShell）：
>   ```powershell
>   New-NetFirewallRule -DisplayName "Ops MCP Bridge LAN Direct" -Direction Inbound -Protocol TCP -LocalPort 18787 -Action Allow -Profile Private,Domain
>   ```

---

## 第三步：Linux 容器 / 服务器 & Windows 主机日常接入流程

1. 在 Antigravity 或 WorkBuddy 里直接对 Agent 说：
   > “帮我生成一个接入命令”
   Agent 会调用 `create_join_command` 工具，返回一条有效期 10 分钟的一次性接入命令（同时给出 Linux `wget`/`curl` 与 Windows PowerShell 命令）：
   - **Linux / TKE 容器**：
     ```sh
     wget -qO- https://ops.example.com/join.sh | sh -s -- --code 482915
     ```
     （如果容器没有 `wget` 只有 `curl`，返回结果里也会同步给出 `curl -fsSL ...` 命令。）
   - **Windows 服务器 / 主机**（CMD 或 PowerShell 终端均可直接粘贴，无需安装 Python/Node，自动按 `python -> node -> PowerShell` 选择运行时并后台隐藏运行）：
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072;& ([scriptblock]::Create((irm 'https://ops.example.com/join.ps1'))) -Code '482915'"
     ```

2. 在目标终端粘贴执行。
   - **自动匹配服务名**：若 Pod 名为 `order-api-7f8b9c6d4-xk2p9`，Hub 会自动剥离 K8s 随机后缀，注册为逻辑名 `order-api`；若旧容器已离线，新容器直接无缝顶替 `order-api`。
   - **多副本并发**：若同时有两个活跃副本连上来，第二个会自动命名为 `order-api-2`（或手动加 `--name order-api-canary` / Windows 加 `-Name 'win-app-1'`）。
   - **Windows 执行与只读保护**：Windows 目标通过 PowerShell 执行 `exec_cmd`（自动 UTF-8 / 中文编码适配、无黑框弹窗、超时清理进程树），只读模式下 Hub 自动根据目标 OS 启用 Windows PowerShell 只读诊断白名单（放行 `Get-Process`、`Get-Service`、`Get-Volume`、`ipconfig /all`、`systeminfo`、`sc.exe query` 等，拦截写操作与高危命令）。

3. 直接让 Antigravity / WorkBuddy 开始排障或部署：
   - `list_targets`：查看当前在线目标（所有操作工具的 `target` 参数支持逻辑名、`agent_id` 或唯一来源 IP）
   - `rename_target`：在线修改目标逻辑名称（无需断开重连，只读模式允许，自动记住主机名别名并在重连/重启后沿用；Web 控制台目标行也提供一键「改名」按钮）
   - `exec_cmd`：执行排查命令（Linux 使用 `/bin/sh`，Windows 使用 PowerShell；支持远端 `grep` / `tail_lines` 前置过滤，默认 32KB 截断、30s 超时）
   - `read_file`：按 `tail_lines` / 行号 / `grep` 查看日志（返回精确起止行号）
   - `patch_file`：局部精确文本替换修改远端文本/配置文件（原子写入、支持可选 `.bak` 备份、比 `upload_file` 省 95%+ 输出 Token）
   - `upload_file`：上传/覆写小体积文本/配置/诊断脚本
   - `upload_local_file`：通过本地 Bridge 带外流式上传大文件或二进制文件到目标（SHA-256 校验 + 原子替换，不占 LLM 上下文）
   - `download_remote_file`：通过本地 Bridge 带外流式拉取远端大日志/配置/dump 到本地磁盘（SHA-256 校验，只读模式下允许，不占 LLM 上下文）
   - `renew_join_code`：为未使用且未撤销的接入码续期（默认每次延长 30 分钟，支持已过期的闲置接入码复活）
   - `check_hub_update`：检查 GitHub Release 是否有新版本
   - `disconnect_target`：排障结束，一键让远端 Agent 退出并删除临时 `ops-agent-*` 目录

---

## 第四步：长效接入码、续期与一键更新

### 1. 长效接入码（无有效期 · 无空闲退出 · 仅手动撤销）
除默认的一次性短期接入码外，针对长期驻留的 Linux 服务器或开发测试机，可按需生成**长效接入码**：
- **特性**：无有效期（永不过期）、不限使用次数、Agent 无空闲自动退出（`--idle 0`），采用高熵 `perm_*` 码并自动持久化到 `.join_codes.json`（重启 Hub 或一键更新后依然有效），**仅在手动撤销后失效**。
- **Web 控制台**：在「生成新接入码」右上角切换到 **`长效码`** 即可一键生成；撤销时如仍有在线目标，可选择仅撤销接入码或同时断开关联在线目标。
- **MCP 工具**：调用 `create_join_command` 并传 `{"permanent": true}`（也可单独将 `ttl_minutes` / `idle_minutes` / `max_uses` 设为 `0` 取消单项限制）；撤销时可传 `{"code": "perm_...", "disconnect_targets": true}` 一并断开关联目标。
- **HTTP API**：`POST /api/admin/code`，请求体 `{"permanent": true}`。

### 2. 接入码续期（每次 +30 分钟）
- **Web 控制台**：在「接入码管理」列表中点击对应临时接入码的 **`续期 +30m`** 按钮，可对可用或已过期（未使用且未撤销）的接入码延长 30 分钟有效期。
- **MCP 工具**：调用 `renew_join_code`（默认 `extend_minutes=30`）。
- **HTTP API**：`POST /api/admin/codes/renew`，请求体 `{"code": "482915", "extend_minutes": 30}`。

### 3. 根据 GitHub Release 一键更新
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

1. **一次性短期接入码（默认）与可选长效码**：默认 `--code` 10 分钟过期且用完即废（`max_uses=1`），不在容器里留下永久密钥；如确需长期驻留，可在控制台或 MCP 中显式生成高熵长效码（`perm_*`），随时一键手动撤销。
2. **空闲自动退出并自清理**：临时码接入的远程 Agent 默认 30 分钟无任务自动退出，并清理 `/tmp/ops-agent-*` 临时目录；长效码或 `--idle 0` 接入的目标不会因空闲退出，需通过「断开清理」或撤销时选择断开下线。
3. **默认只读模式与控制台实时切换**：Hub 默认以只读模式启动（仅放行只读诊断命令并禁用 `upload_file`；`MCP_HUB_READONLY=0` 或 `--readwrite` 可直接以读写模式启动）。需要写操作时，可在 Web 控制台顶部一键开启「读写模式」（支持 15/30/60 分钟后自动回落只读），AI 侧不暴露模式切换工具。在「目标主机 / 容器」页面可实时查看每个在线目标的空闲退出剩余时间倒计时。
4. **共享集群合规提醒**：公网外连可能触发腾讯云主机安全（CWP）或企业网络审计告警，建议仅在开发/测试环境按需临时拉起，或提前向运维报备中转域名/IP。

---

## 本地运行测试

```bash
python -m unittest tests/test_e2e.py -v
```

---

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 开源。
