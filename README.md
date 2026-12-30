# atrust-cli

基于 Zig 0.17.1 的深信服 aTrust / EasyConnect / 奇安信（QAX）/ OpenVPN 无头 CLI，提供 Web 认证控制台以及 SOCKS5、HTTP 代理。

支持四个后端：

- `atrust`：连接 aTrust 门户和本机 `aTrustCore`。
- `easyconnect`：连接 EasyConnect 门户和本机 `ECAgent`。
- `qax`：连接本机奇安信（网神 Legendsec）`vpncore` 控制面与代理接口。
- `openvpn`：管理本机 OpenVPN 客户端进程和 Unix management socket。

项目不包含官方安装包或闭源运行库。真实环境需要自行安装对应客户端，或使用 `--mock-sdk` 做本地测试。

## 快速开始

```bash
zig build -Doptimize=ReleaseSafe
zig build test
./zig-out/bin/atrust-cli serve --backend atrust --mock-sdk
```

默认端口为 Web `8080`、SOCKS5 `1080`、HTTP `8118`。完整用法见：

- [开发与本地测试](docs/development.md)
- [Docker 与发布包](docs/deployment.md)
- [CLI、认证与代理](docs/cli.md)

## 目录

- `src/`：Zig 源码与单元测试
- `docker/`：Docker 镜像和 Compose 配置
- `scripts/`：发布打包脚本
- `.github/workflows/`：CI 与 Release 流程
