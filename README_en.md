# Ops MCP Hub

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE) | [中文](README.md) | **English**

A zero-dependency operations MCP hub for **ephemeral TKE/Kubernetes containers, Linux servers, and Windows hosts**. Run `hub.py` once on your server and configure your local **Antigravity / WorkBuddy** MCP client once. Whenever a new container, Linux server, or Windows machine needs troubleshooting or deployment, paste a single one-line join command to register it online within 10 seconds—and automatically exit and clean up its temporary directory when finished.

## Directory Structure

```text
mcp_hub/
├── hub.py                     # Zero-dependency MCP Hub server (Python 3.10+ stdlib)
├── mcp_stdio_bridge.py        # Local Stdio -> Streamable HTTP MCP bridge
├── agents/
│   ├── join.sh                # Linux one-line join bootstrapper (auto-selects python3/node/sh)
│   ├── join.ps1               # Windows one-line join bootstrapper (auto-selects python/node/powershell)
│   ├── agent.py               # Python 3.7+ remote agent (stdlib, Linux & Windows)
│   ├── agent.mjs              # Node.js 14+ remote agent (built-in modules, Linux & Windows)
│   ├── agent.sh               # Linux POSIX /bin/sh + curl/wget fallback agent
│   └── agent.ps1              # Windows pure PowerShell 5.1/7 zero-dependency fallback agent
├── deploy/
│   ├── install.sh                  # Zero-argument interactive one-click installer (supports curl | bash & CF Tunnel)
│   ├── deploy_server.sh            # Linux systemd service installer
│   ├── setup_tls.sh                # Native TLS interactive wizard (self-signed / Cloudflare Origin CA)
│   ├── setup_cf_tunnel.sh          # Cloudflare Tunnel interactive wizard (Token / Browser Auth / Quick)
│   ├── update_server.sh            # CLI one-click updater via GitHub Releases
│   ├── Caddyfile.example           # Caddy automatic HTTPS reverse proxy template
│   ├── nginx.conf.example          # Nginx HTTPS reverse proxy template (buffering disabled)
│   ├── Dockerfile                  # Optional container deployment template
│   └── docker-compose.cf-tunnel.yml # Port-free Docker + cloudflared stack template
├── web/
│   └── index.html                  # Built-in Web Ops Console (codes, targets, profiles, logs, CF Tunnel, updates)
├── configs/
│   ├── antigravity_mcp.json   # Antigravity MCP client config template
│   └── workbuddy_mcp.json     # WorkBuddy MCP client config template
├── tests/
│   └── test_e2e.py            # Local end-to-end test suite
├── README.md                  # Chinese documentation
├── README_en.md               # English documentation
└── LICENSE                    # Apache License 2.0
```

---

## Step 1: Deploy the Hub Server

### Option 0: Zero-Argument Interactive One-Click Installer (Recommended)

Whether deploying on a **private/NAT host without a public IP** (via Cloudflare Tunnel) or a **cloud server with a public IP**, paste one command and pick a number from the interactive menu to complete installation, tunnel setup, and print the console URL and token:

```bash
# Remote one-click install (no prior git clone required)
curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash

# Or run directly inside a cloned repository
bash deploy/install.sh
```

The interactive menu supports 4 modes:
1. **Fixed-Domain Cloudflare Tunnel (Paste Token — Recommended)** — paste your Tunnel Token and the fixed domain is automatically discovered from Cloudflare routing;
2. **Fixed-Domain Cloudflare Tunnel (One-Click Browser Authorization)** — enter your domain, approve in browser, and the script creates the tunnel, configures DNS CNAME, and starts the service;
3. **Free Temporary Quick Tunnel** — zero account and zero domain required; generates `https://*.trycloudflare.com` immediately;
4. **Direct Port Deployment** — listen directly on a port (for servers with a public IP).

> **Firewall / Security Group Note**: With Cloudflare Tunnel, **no public IP and no inbound ports are needed** (listens only on `127.0.0.1`). For direct HTTP testing, open `8787/TCP`; for HTTPS reverse proxy, open `80/TCP` and `443/TCP`.

### Option 1: 1-Minute Quick Start (Dev / Test)

Upload the repository to your server (e.g., `/opt/mcp_hub`) and run:

```bash
cd /opt/mcp_hub
bash deploy/deploy_server.sh
```

The script detects `python3`, generates a random `MCP_HUB_TOKEN` in `/etc/ops-mcp-hub.env`, registers and starts the `ops-mcp-hub` systemd service, and prints `MCP_HUB_PORT`, `MCP_HUB_TOKEN`, and `/health` status.

You can also run it manually in the foreground:

```bash
python3 hub.py --port 8787 --public-url http://<YOUR_SERVER_PUBLIC_IP>:8787
```

### Option 2: Domain + HTTPS (Reverse Proxy)

Point your domain (e.g., `ops.example.com`) to the server:
- **Caddy**: see [Caddyfile.example](deploy/Caddyfile.example) for automatic TLS;
- **Nginx**: see [nginx.conf.example](deploy/nginx.conf.example) — **keep `proxy_buffering off` and `proxy_read_timeout 120s`** so long-polling and SSE work smoothly;
- Set `MCP_HUB_PUBLIC_URL=https://ops.example.com` in `/etc/ops-mcp-hub.env` and restart:

```bash
systemctl restart ops-mcp-hub
```

### Option 3: Native TLS (No Nginx/Caddy — Ideal for Cloudflare CDN Ports like 2096)

If your domain uses **Cloudflare CDN (proxied)** on a Cloudflare-supported HTTPS port (`443 / 2053 / 2083 / 2087 / 2096 / 8443`), e.g., `https://ops.example.com:2096/`:

#### Mode A: One-Line Auto Self-Signed Certificate (Works with Cloudflare `Full` SSL Mode)

Hub automatically generates and persists a 10-year self-signed certificate (reused across restarts):

```bash
# Interactive wizard
bash /opt/ops-mcp-hub/deploy/setup_tls.sh

# Non-interactive one-liner
bash /opt/ops-mcp-hub/deploy/setup_tls.sh --self-signed --domain ops.example.com --port 2096

# Enable during initial installation
PORT=2096 PUBLIC_URL=https://ops.example.com:2096 TLS_SELF_SIGNED=1 bash deploy/deploy_server.sh

# Foreground test
python3 hub.py --port 2096 --tls-self-signed --public-url https://ops.example.com:2096
```

Set Cloudflare **SSL/TLS → Overview** to **Full** and allow `2096/TCP` on your firewall.

#### Mode B: Paste Cloudflare Origin Certificate (Works with Cloudflare `Full (strict)`)

Run `bash /opt/ops-mcp-hub/deploy/setup_tls.sh` and select **`2) Paste Cloudflare Origin Certificate`**. The wizard validates the cert/key pair, sets permissions, updates `/etc/ops-mcp-hub.env`, and restarts the service.

> For manual configuration in `/etc/ops-mcp-hub.env`, set `MCP_HUB_TLS_CERT`, `MCP_HUB_TLS_KEY` (optional for combined PEM), and optional `MCP_HUB_TLS_CLIENT_CA` (Cloudflare Authenticated Origin Pulls mTLS). Native TLS enforces TLS 1.2+ with asynchronous 15s handshake timeouts in worker threads.

### Option 4: Cloudflare Tunnel (No Public IP / Zero Inbound Ports)

Deploy safely on private networks, home servers, NAT VPS, or workstations via built-in **Cloudflare Tunnel (`cloudflared`)**, listening locally on `127.0.0.1` only.

#### Mode A: Fixed-Domain Named Tunnel (Zero Trust Token — Recommended for Production)

1. Open [Cloudflare Zero Trust](https://one.dash.cloudflare.com/) → **Networks → Tunnels → Create a tunnel (`cloudflared`)**.
2. Copy the **Tunnel Token** (`eyJ...`; pasting the full `cloudflared service install eyJ...` command also works).
3. Add a **Public Hostname** (e.g., `ops.example.com`) pointing to Service **`HTTP` → `127.0.0.1:8787`**.
4. Run the wizard or one-liner on the server (`hub.py` auto-detects the public domain from `cloudflared` ingress rules):

```bash
# Interactive wizard (auto-installs cloudflared)
bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh

# Single-argument systemd configuration
bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh --token "<YOUR_TUNNEL_TOKEN>" --protocol http2

# Fresh server one-click install + tunnel
curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash -s -- --cf-token "<YOUR_TUNNEL_TOKEN>"

# Manual foreground run (Token passed via env var, hidden from ps args)
MCP_HUB_HOST=127.0.0.1 MCP_HUB_CF_TUNNEL=token MCP_HUB_CF_TUNNEL_PROTOCOL=http2 \
  MCP_HUB_CF_TUNNEL_TOKEN="<YOUR_TUNNEL_TOKEN>" python3 hub.py
```

#### Mode B: Browser One-Click Authorization (Auto-Create Tunnel & DNS)

```bash
bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh --auto-login ops.example.com --protocol http2

# Or fresh server install:
curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash -s -- --cf-domain ops.example.com
```

#### Mode C: Free Temporary Quick Tunnel (Zero Account / Zero Domain)

```bash
# Fresh server one-click install
curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/install.sh | bash -s -- --cf-quick

# Manual foreground run (requires cloudflared)
python3 hub.py --host 127.0.0.1 --cf-tunnel quick --cf-tunnel-protocol http2

# Enable on an existing installation
bash /opt/ops-mcp-hub/deploy/setup_cf_tunnel.sh --quick --protocol http2
```

> **Note**: Quick Tunnels assign a new random `*.trycloudflare.com` hostname on each restart; use Mode A or Mode B for long-term deployments.

#### Mode D: Port-Free Docker Compose Deployment

See [docker-compose.cf-tunnel.yml](deploy/docker-compose.cf-tunnel.yml) (set Cloudflare Public Hostname Service to `http://ops-mcp-hub:8787`, zero host ports exposed):

```bash
# Named Tunnel with Token
MCP_HUB_TOKEN=$(openssl rand -hex 16) \
MCP_HUB_PUBLIC_URL=https://ops.example.com \
CF_TUNNEL_TOKEN="<YOUR_TUNNEL_TOKEN>" \
CF_TUNNEL_PROTOCOL=http2 \
docker compose -f deploy/docker-compose.cf-tunnel.yml up -d

# Or temporary Quick Tunnel
MCP_HUB_TOKEN=$(openssl rand -hex 16) \
CF_TUNNEL_PROTOCOL=http2 \
docker compose -f deploy/docker-compose.cf-tunnel.yml --profile quick up -d ops-mcp-hub cloudflared-quick
```

> **Network & Console Tips**:
> - In networks that block UDP/7844 (QUIC), set `--cf-tunnel-protocol http2` (or `MCP_HUB_CF_TUNNEL_PROTOCOL=http2`) to force pure TCP/443 outbound; if dual-stack issues occur, also set `MCP_HUB_CF_TUNNEL_EDGE_IP_VERSION=4`.
> - Once enabled, the Web Console displays a live `CF Tunnel` badge, redacted `cloudflared` logs, and a one-click Reconnect button.

---

## Step 2: Configure Local Antigravity & WorkBuddy (One-Time Setup)

1. **Antigravity**: see [antigravity_mcp.json](configs/antigravity_mcp.json)
   - **Strongly recommended: `ops-hub-stdio`** (via local `mcp_stdio_bridge.py`) — unlocks full context-saving optimizations: auto-spilling oversized or >2000-char single-line `exec_cmd`/`read_file` outputs to local temp files (returning head/tail summaries with omitted error line counts), end-to-end JSON unescaping and terminal noise cleaning (ANSI, backspace, trailing whitespace, PowerShell CLIXML progress blocks, CR progress bars, consecutive repeated lines), compact parameter-level schemas & `list_targets`/`create_join_command` outputs, transparent HTTP `gzip`, and zero-context streaming file transfer (`upload_local_file` / `download_remote_file`).
   - If local Python is unavailable, connect directly via Streamable HTTP (add `?compact=1` or Header `X-Ops-Compact: 1` for server-side unescaping & compaction: `serverUrl: https://<domain-or-ip>/mcp?compact=1` + `Authorization: Bearer <TOKEN>`).
2. **WorkBuddy**: see [workbuddy_mcp.json](configs/workbuddy_mcp.json)
   - Also recommended to use `ops-hub-stdio`; for direct connections use Streamable HTTP (`/mcp?compact=1`) or Legacy SSE (`/sse?token=<TOKEN>&compact=1`).

> **Important**: Configure only **one** connection method in your client (do not mount both `ops-hub-http` and `ops-hub-stdio` at the same time, or tool schemas will consume double context).
> **Bridge options**: `--spill-bytes <N>` (override auto-spill threshold; `0` disables; defaults: `exec_cmd` 6KB / `read_file` 10KB), `--tools-profile core|full` (`core` exposes only the 9 high-frequency ops tools to further reduce per-turn schema overhead), `--output-dir <DIR>`, `--download-dir <DIR>`, `--all-tools` (include `push_staged_file`), `--raw` (pass Hub JSON through untouched).
>
> **LAN Direct Bypass (enabled by default)**: Keep `hub.py` on a fixed cloud server while automatically bypassing relay traffic for same-network targets (same egress public IP, same `/24` private subnet, or configured `--lan-direct-subnets`). The Hub brokers a reverse LAN connection from the agent (Python / Node / PowerShell) directly to the local Bridge so `exec_cmd`, `read_file`, `patch_file`, `upload_file`, and streaming `upload_local_file` / `download_remote_file` run over local Gigabit LAN (recorded as `lan_direct` in Hub audit logs and Bridge stderr) while preserving Hub-authoritative readonly/profile-guard enforcement and async audit logging. Non-LAN or unreachable targets fall back transparently to the cloud Hub.
> - LAN-direct Bridge flags: `--lan-direct-port 18787` (fixed local port for firewall rules), `--lan-direct-host <LAN_IP>` (explicit local IPv4), `--lan-direct-subnets "10.0.0.0/8,172.16.0.0/12"` (routable private CIDRs), `--no-lan-direct` (disable bypass).
> - Windows one-time firewall allow rule (Administrator PowerShell):
>   ```powershell
>   New-NetFirewallRule -DisplayName "Ops MCP Bridge LAN Direct" -Direction Inbound -Protocol TCP -LocalPort 18787 -Action Allow -Profile Private,Domain
>   ```

---

## Step 3: Daily Onboarding & Operations (Linux & Windows)

1. Ask your Agent in Antigravity or WorkBuddy:
   > "Generate a join command"
   The Agent calls `create_join_command` and returns a 10-minute one-time join command for both Linux (`wget`/`curl`) and Windows (PowerShell):
   - **Linux / TKE Container**:
     ```sh
     wget -qO- https://ops.example.com/join.sh | sh -s -- --code 482915
     ```
     (`curl -fsSL ...` is also provided automatically.)
   - **Windows Server / Host** (works in CMD or PowerShell without Python/Node; auto-selects `python -> node -> PowerShell` and runs hidden in background):
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072;& ([scriptblock]::Create((irm 'https://ops.example.com/join.ps1'))) -Code '482915'"
     ```

2. Paste and run on the target machine:
   - **Automatic service naming**: K8s Pod suffixes (e.g. `order-api-7f8b9c6d4-xk2p9`) are stripped automatically to register as `order-api`, seamlessly taking over from offline pods.
   - **Multi-replica naming**: Concurrent active replicas are named `order-api-2`, etc. (or override with `--name` / `-Name`).
   - **Windows execution & readonly protection**: Runs `exec_cmd` via PowerShell with automatic UTF-8 encoding, hidden windows, process-tree cleanup on timeout, and OS-aware Windows PowerShell read-only diagnostic allowlisting.

3. Available MCP tools for troubleshooting & deployment:
   - `list_targets`: Inspect connected targets (`target` accepts logical name, `agent_id`, or unique remote IP)
   - `rename_target`: Rename online targets without disconnecting (remembers hostname aliases across reconnects/restarts)
   - `exec_cmd`: Run shell commands (`/bin/sh` on Linux, PowerShell on Windows) with optional remote `grep` / `tail_lines` pre-filtering
   - `read_file`: Read logs/configs by `tail_lines`, `start_line`/`end_line`, or `grep` (returns exact line ranges)
   - `patch_file`: Apply targeted exact-text replacements to remote text/config files (atomic write, optional `.bak` backup, saves 95%+ output tokens vs `upload_file`)
   - `upload_file`: Write/overwrite small text, config, or script files
   - `upload_local_file`: Out-of-band streaming upload of large/binary files via Bridge (SHA-256 verified, atomic replace, zero LLM context overhead)
   - `download_remote_file`: Out-of-band streaming download of large logs/binaries to local disk via Bridge (SHA-256 verified, allowed in readonly mode, zero LLM context overhead)
   - `get_target_profile` / `upsert_target_profile` / `delete_target_profile`: Maintain free-form persistent per-host environment profiles with write-guard protection
   - `renew_join_code` / `list_join_codes` / `revoke_join_code`: Manage temporary and permanent join codes
   - `check_hub_update`: Check GitHub Releases for newer Hub versions
   - `disconnect_target`: Gracefully stop the remote agent and remove its temporary `ops-agent-*` directory

---

## Step 4: Permanent Join Codes, Renewal & One-Click Updates

### 1. Permanent Join Codes (No Expiration · No Idle Exit · Manual Revoke Only)
For long-lived Linux/Windows hosts, generate a **permanent join code**:
- High-entropy `perm_*` code with no TTL, unlimited uses, `--idle 0` (no idle auto-exit), persisted in `.join_codes.json` across restarts/updates, invalidated only via manual revocation.
- **Web Console**: Toggle **`Permanent`** in the Create Join Code panel.
- **MCP**: `create_join_command` with `{"permanent": true}`; revoke with `{"code": "perm_...", "disconnect_targets": true}`.
- **HTTP API**: `POST /api/admin/code` with `{"permanent": true}`.

### 2. Join Code Renewal (+30 Minutes)
- **Web Console**: Click **`Renew +30m`** on any unused, non-revoked temporary code (also revives expired unused codes).
- **MCP**: `renew_join_code` (default `extend_minutes=30`).
- **HTTP API**: `POST /api/admin/codes/renew` with `{"code": "482915", "extend_minutes": 30}`.

### 3. One-Click Updates via GitHub Releases
Checks `Jeanbin/mcp_hub` by default (override via `--github-repo` or `MCP_HUB_GITHUB_REPO`):
- **Web Console**: Open the **System Update** tab → **Check Latest** → **Update & Restart** (downloads release archive, verifies syntax, backs up old files to `.update_backup/`, and restarts).
- **Python CLI**:
  ```bash
  python3 /opt/ops-mcp-hub/hub.py --check-update
  python3 /opt/ops-mcp-hub/hub.py --update
  # Or pin a specific release tag:
  python3 /opt/ops-mcp-hub/hub.py --update --target-version v0.2.16
  ```
- **Linux One-Line Script**:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Jeanbin/mcp_hub/main/deploy/update_server.sh | bash
  ```

---

## Security & Shared Cluster Guidelines

1. **Ephemeral Codes by Default**: Standard `--code` expires in 10 minutes with `max_uses=1`, leaving no permanent credentials inside containers. Permanent `perm_*` codes are opt-in and instantly revocable.
2. **Idle Auto-Exit & Self-Cleanup**: Agents joined via temporary codes exit automatically after 30 minutes of inactivity and remove `/tmp/ops-agent-*`.
3. **Read-Only by Default & Dual Login**: Hub starts in read-only mode by default (blocks write commands, `patch_file`, and `upload_file`; override with `MCP_HUB_READONLY=0` or `--readwrite`). Switch temporarily to read-write mode (with 15/30/60-minute auto-revert) only from the Web Console—never exposed as an AI tool. Web Console supports dual login (customizable Admin Password or `MCP_HUB_TOKEN`).
4. **Shared Cluster Compliance**: Outbound connections from shared clusters may trigger host security (CWP/EDR) alerts; use in dev/test environments or pre-approve your relay domain/IP with security teams.

---

## Running Tests Locally

```bash
python -m unittest tests/test_e2e.py -v
```

---

## License

This project is open-sourced under the [Apache License 2.0](LICENSE).
