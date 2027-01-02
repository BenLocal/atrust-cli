# CLI、认证与代理

## 常用命令

| 命令 | 作用 |
| --- | --- |
| `serve` | 启动 Web、API、SOCKS5 和 HTTP 代理 |
| `status [--json]` | 查询认证和代理状态 |
| `login` / `logout` | 登录或注销 |
| `captcha` / `sms` / `totp` / `radius` | 处理二次认证 |
| `env` | 输出代理环境变量 |
| `sdk-check` | 只读检查本机核心服务 |

完整帮助：

```bash
./zig-out/bin/atrust-cli --help
./zig-out/bin/atrust-cli serve --help
```

常用环境变量包括 `ATRUST_BACKEND`、`ATRUST_SERVER`、`ATRUST_USERNAME`、`ATRUST_PASSWORD`、`ATRUST_WEB_TOKEN`、`ATRUST_CORE_PORT`、`ATRUST_STATE_DIR`、`ECAGENT_PORT`、`QAX_CONTROL_PORT`、`OPENVPN_CONFIG` 和 `OPENVPN_BIN`。`ATRUST_STATE_DIR` 用于保存 aTrust 的信任 Cookie，程序会自动创建缺失的目录。原生运行未设置时，默认使用 `XDG_STATE_HOME/atrust-cli`，没有 `XDG_STATE_HOME` 时使用 `~/.local/state/atrust-cli`。Docker 镜像默认使用 `/var/lib/atrust-cli`。敏感值放在未提交的 `.env` 中。

## OpenVPN 后端

OpenVPN 后端启动并管理一个本机 OpenVPN 客户端进程。配置文件中的证书、私钥和远端地址由 OpenVPN 负责处理，用户名和密码可以通过 CLI 或环境变量提供。

```bash
./zig-out/bin/atrust-cli serve \
  --backend openvpn \
  --openvpn-config /etc/openvpn/client/work.ovpn \
  --username alice \
  --password 'secret'
```

OpenVPN 需要访问 `/dev/net/tun` 和网络管理权限。容器部署可以把 `.ovpn` 文件放到 `docker/openvpn/`，然后执行：

```bash
docker compose -f docker/docker-compose.yml --profile openvpn up -d --build
```

OpenVPN 的 management socket 默认是本地 Unix socket，路径可以通过 `OPENVPN_MANAGEMENT_SOCKET` 指定。第一版支持普通用户名密码认证，OTP、`static-challenge` 和硬件令牌需要后续适配。

## 代理示例

```bash
curl --socks5-hostname 127.0.0.1:1080 https://internal.example/
git -c http.proxy=http://127.0.0.1:8118 clone https://git.internal/repo.git
ssh -o ProxyCommand='nc -X 5 -x 127.0.0.1:1080 %h %p' user@10.20.30.40
```

代理默认在 VPN 连接前拒绝转发。只有调试时才使用 `--allow-proxy-without-vpn`。
