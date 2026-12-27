# atrust-cli

基于 **Zig (0.17.1)** 实现的深信服 aTrust / EasyConnect 无头 CLI、Web 认证控制台与 SOCKS5 / HTTP 代理工具。
核心思路：**不打包专有闭源 `.deb` 或 `.so`**，支持通过 `--backend` 切换两种底层协议栈：
- `atrust`（默认）：直连门户 `/passport/v1/*` 完成密码加密、图形验证码、短信与 TOTP 认证后，通过本机 `aTrustCore` HTTPS API（`127.0.0.1:54630/v1/*`）下发 `sidTicket` 拉起隧道，**默认使用 Zig 原生 `std.crypto.tls.Client`（零 `.so` / OpenSSL 依赖）**。
- `easyconnect`（路线 B）：直连门户 `/por/*.csp` 完成密码加密、图形验证码、短信与 TOTP 认证后，通过本地 `ECAgent` HTTPS API（`127.0.0.1:54530`）下发 `TWFID` 拉起 `svpnservice`/`CSClient` 隧道（遇到老旧静态 RSA `ECAgent` 时自动按需回退加载 `libssl`），**无需 `easyconn` 二进制或 VNC**。

---

## 功能特性

- **双后端支持（`--backend atrust|easyconnect`）**：两个后端均采用纯 HTTPS 协议，分别对接 aTrust 门户 + `aTrustCore`（`127.0.0.1:54630`）与 EasyConnect 门户 `/por/*.csp` + `ECAgent`（`127.0.0.1:54530`），同样支持无头图形验证码、短信、TOTP 与 Radius 认证。
- **Web 认证控制台（单页零外链）**：当登录遇到 **图形验证码 / 短信验证码 / TOTP 动态令牌 / Radius 认证 / 人工扫码或 SSO** 时，自动停在对应认证阶段，打开浏览器即可查看验证码图片、刷新/提交验证码或跳转可选 noVNC 画面。
- **内置 SOCKS5 & HTTP/HTTPS CONNECT 代理**：默认开启 fail-closed 门禁——隧道未连通前拒绝转发（返回 SOCKS5 unreachable / HTTP `503`），认证通过后自动放行内网流量（支持 `socks5h://` 远程 DNS 解析）。
- **完整 CLI 控制面**：支持 `serve`、`status`、`login`、`captcha`、`sms`、`totp`、`radius`、`logout`、`env`、`sdk-check` 等子命令。
- **Safe Mock 模式（`--mock-sdk`）**：无需真实 VPN 环境即可在本地验证登录状态机、Web 验证码交互与双协议代理通路。

---

## 直接安装 Release 包或拉取 Docker 镜像

每次推送 `v*` 标签（例如 `git tag v0.1.0 && git push origin v0.1.0`）时，GitHub Actions 会自动构建并发布以下产物：

### 1. Debian / Ubuntu 安装包（`.deb`）与免安装压缩包（`.tar.gz`）

在 [Releases](https://github.com/BenLocal/atrust-cli/releases) 页面下载对应架构（`amd64` / `arm64`，兼容 glibc `>= 2.31`）：

```bash
# Debian / Ubuntu（含 systemd 服务模板 /lib/systemd/system/atrust-cli.service）
sudo apt install ./atrust-cli_<version>_amd64.deb

# 免安装压缩包
tar -xzf atrust-cli-<version>-linux-amd64.tar.gz
./atrust-cli-<version>-linux-amd64/atrust-cli --help
```

### 2. 预构建多架构 Docker 镜像（GHCR）

Docker 镜像拆分为两个独立变体：
- **`atrust`**：包含 aTrust 所需依赖以及可选的 Xvfb / noVNC 图形托盘支持。
- **`easyconnect`**：轻量级纯无头镜像（无 X11 / GTK / noVNC 依赖），内置 `libssl3` 直连门户与本地 `ECAgent`。

```bash
# aTrust 镜像
docker pull ghcr.io/benlocal/atrust-cli/atrust:latest

# EasyConnect 轻量无头镜像
docker pull ghcr.io/benlocal/atrust-cli/easyconnect:latest
```

---

## 快速开始（本机源码构建）

### 1. 编译与单元测试

> 要求：Zig `0.17.1` 及 Linux glibc 环境。

```bash
zig build -Doptimize=ReleaseSafe
zig build test
```

编译产物位于 `zig-out/bin/atrust-cli`。

### 2. 检查本机 `aTrustCore` / `ECAgent` 与 `libssl`（只读）

如果本机已安装官方 Linux aTrust 或 EasyConnect 客户端，可只读检测 `libssl` 加载与本机核心服务端口连通性（**不会修改当前登录会话**）：

```bash
./zig-out/bin/atrust-cli sdk-check --backend atrust --core-port 54630
./zig-out/bin/atrust-cli sdk-check --backend easyconnect --ecagent-port 54530
```

### 3. 本地 `--mock-sdk` 端到端体验

```bash
# 终端 1：启动 mock 守护进程（Web:18080, SOCKS5:18081, HTTP:18082；可切换 --backend easyconnect）
./zig-out/bin/atrust-cli serve --backend atrust --mock-sdk \
  --web-port 18080 \
  --socks-port 18081 \
  --http-proxy-port 18082
```

在终端 2 中体验图形验证码 + 短信二次认证流程（mock 用户名包含 `captcha` 会依次触发图形验证码 `4829` 和短信验证码 `123456`）：

```bash
export ATRUST_API=http://127.0.0.1:18080

./zig-out/bin/atrust-cli status
./zig-out/bin/atrust-cli login --server https://vpn.example.com -u alice-captcha -p secret
# 打开浏览器访问 http://127.0.0.1:18080/ 也可看到图形验证码并输入，或使用 CLI：
./zig-out/bin/atrust-cli captcha 4829
./zig-out/bin/atrust-cli sms --send
./zig-out/bin/atrust-cli sms 123456
./zig-out/bin/atrust-cli env

# 通过代理访问验证
curl --socks5-hostname 127.0.0.1:18081 http://127.0.0.1:18080/api/status
curl -x http://127.0.0.1:18082 http://127.0.0.1:18080/api/status
```

Mock 触发规则（仅 `--mock-sdk` 下生效）：
- 用户名包含 `captcha`：触发 `need_captcha`（正确码 `4829`），之后继续触发 `need_sms`（正确码 `123456`）
- 用户名包含 `totp`：触发 `need_totp`（正确码 `654321`）
- 用户名包含 `radius`：触发 `need_radius`（正确码 `rad-ok`）
- 用户名包含 `sso` 或 `qr`：触发 `need_human`（需人工完成页面/扫码）

---

## Docker 部署（配合官方 `.deb`）

本仓库**不包含**任何深信服安装包或闭源 `.so`。容器化运行真实隧道需要由用户自行放入官方 Linux `.deb` 安装包，并授予容器 `NET_ADMIN` 权限及 `/dev/net/tun` 设备。

### 1. 准备环境与安装包

```bash
cp .env.example .env
# 编辑 .env 填入 ATRUST_SERVER、ATRUST_USERNAME、ATRUST_PASSWORD 等配置

# 按需将从官方渠道获取的 Linux .deb 放入对应子目录（均已被 .gitignore 忽略）：
# - aTrust:
cp /path/to/aTrustInstaller_*.deb docker/packages/atrust/
# - EasyConnect:
cp /path/to/EasyConnect_*.deb docker/packages/easyconnect/
```

### 2. 启动容器

通过 Docker Compose profile 分别启动对应镜像：

```bash
cd docker

# 启动 aTrust 容器
docker compose --profile atrust up -d --build

# 或启动 EasyConnect 容器
docker compose --profile easyconnect up -d --build
```

也可以直接使用 `docker build --target` 单独构建某一镜像：

```bash
docker build -f docker/Dockerfile --target atrust -t atrust-cli-atrust .
docker build -f docker/Dockerfile --target easyconnect -t atrust-cli-easyconnect .
```

默认端口全部严格绑定在宿主机回环地址 `127.0.0.1`：
- **Web 认证控制台**：`http://127.0.0.1:8080/`
- **SOCKS5 代理**：`127.0.0.1:1080`
- **HTTP 代理**：`127.0.0.1:8118`

> 如需无 `.deb` 测试容器编排，可在 `.env` 中设置 `ATRUST_MOCK_SDK=1`。
> 仅 **`atrust`** 镜像支持可选 noVNC：如组织开启了浏览器 SSO 或二维码扫码等 SDK 无法直接表达的挑战，可设置 `ATRUST_ENABLE_NOVNC=1` 与 `ATRUST_NOVNC_URL=http://127.0.0.1:6080/vnc.html`，并在 `docker/docker-compose.yml` 的 `atrust` 服务中取消 `6080` 端口注释，通过 Web 控制台内置面板远程完成扫码。

---

## 代理使用示例

```bash
# 导入环境变量
eval "$(./zig-out/bin/atrust-cli env)"

# curl（推荐使用 socks5h:// 让内网域名在 VPN 容器侧解析）
curl --socks5-hostname 127.0.0.1:1080 https://internal.corp.local/

# Git over HTTP proxy
git -c http.proxy=http://127.0.0.1:8118 clone https://git.internal.local/repo.git

# SSH over SOCKS5
ssh -o ProxyCommand="nc -X 5 -x 127.0.0.1:1080 %h %p" user@10.20.30.40
```

---

## CLI 子命令速查

| 命令 | 说明 |
| --- | --- |
| `serve [options]` | 启动守护进程（Web UI + API + SOCKS5 + HTTP 代理） |
| `status [--json]` | 查询当前认证阶段、隧道与代理状态 |
| `login --server <url> -u <user> -p <pass> [--wait]` | 触发登录（可选 `--wait` 轮询等待直到连通） |
| `captcha [--fetch [--out <path>] \| <code>]` | 拉取图形验证码（可选保存到本地图片）或提交验证码 |
| `sms [--send \| <code>]` | 发送短信验证码或提交收到的短信码 |
| `totp <code>` | 提交 TOTP 动态口令 |
| `radius <token>` | 提交 Radius 令牌 |
| `logout` | 注销当前会话 |
| `env` | 打印 `ALL_PROXY` / `HTTP_PROXY` / `HTTPS_PROXY` 导出命令 |
| `sdk-check [--core-port <p>] [--ecagent-port <p>]` | 只读检查 `libssl` 与本机 `aTrustCore` / `ECAgent` 端口状态 |

常用 `serve` 参数：
- `--backend <atrust|easyconnect>`（或 `ATRUST_BACKEND`）：选择 VPN 后端（默认 `atrust`）。
- `--core-port <port>`（或 `ATRUST_CORE_PORT`）：`atrust` 后端的 `aTrustCore` HTTPS 端口（默认 `54630`）。
- `--ecagent-port <port>`（或 `ECAGENT_PORT`）：`easyconnect` 后端的 `ECAgent` HTTPS 端口（默认 `54530`，自动探测 `54530 + n*11`）。
- `--web-token <secret>`（或 `ATRUST_WEB_TOKEN`）：要求 `/api/*` 请求携带 `X-Auth-Token` 或 `Authorization: Bearer`（注意：暴露到非回环网卡前务必配置）。
- `--allow-proxy-without-vpn`：仅调试使用，允许在未连接 VPN 时也放行代理转发。
- `--keepalive-target <host:port>` / `--keepalive-interval <sec>`（或 `ATRUST_KEEPALIVE_TARGET` / `ATRUST_KEEPALIVE_INTERVAL`，默认 `60` 秒，最小 `10` 秒）：已连接状态下定期向指定内网地址发起轻量 TCP 探测，防止隧道因空闲被网关踢线；EasyConnect 后端还会每 `45` 秒自动请求一次 `/por/timequery.csp` 维持门户会话。
- `--auto-reconnect`（或 `ATRUST_AUTO_RECONNECT=1`）：意外断线后按退避间隔（10s/30s/60s/120s，最多 5 次）自动重连；遇到短信/TOTP/图形验证码/人工认证或密码错误/锁号时立即停止重试，防止锁号。
- `--notify-webhook <url>`（或 `ATRUST_NOTIFY_WEBHOOK`）：在断线、需要二次认证或重连失败/恢复时向指定 HTTP/HTTPS Webhook 发送 JSON 告警。
