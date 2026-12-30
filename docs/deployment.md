# Docker 与发布包

## Release

推送 `v*` 标签会构建 `amd64`、`arm64` 的 `.deb`、`.tar.gz` 和 GHCR 镜像。产物发布在 [GitHub Releases](https://github.com/BenLocal/atrust-cli/releases)。

## Docker Compose

真实隧道需要官方 Linux `.deb`，仓库不会代为提供。准备配置和安装包：

```bash
cp .env.example .env
cp /path/to/aTrustInstaller_*.deb docker/packages/atrust/
# EasyConnect 放到 docker/packages/easyconnect/
# 奇安信 (QAX) VPN 放到 docker/packages/qax/
# OpenVPN 客户端配置放到 docker/openvpn/client.ovpn
```

启动对应后端：

```bash
docker compose -f docker/docker-compose.yml --profile atrust up -d --build
docker compose -f docker/docker-compose.yml --profile easyconnect up -d --build
docker compose -f docker/docker-compose.yml --profile qax up -d --build
docker compose -f docker/docker-compose.yml --profile openvpn up -d --build
```

默认绑定：Web `127.0.0.1:8080`，SOCKS5 `127.0.0.1:1080`，HTTP `127.0.0.1:8118`。设置 `ATRUST_MOCK_SDK=1` 可在没有 `.deb` 时运行测试容器。
