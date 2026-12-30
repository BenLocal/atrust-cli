# 开发与本地测试

要求 Zig `0.17.1`，版本约束见 `build.zig.zon`。

```bash
zig build
zig build -Doptimize=ReleaseSafe
zig build test
zig fmt src/ build.zig build.zig.zon
zig fmt --check src/ build.zig build.zig.zon
```

构建产物为 `zig-out/bin/atrust-cli`。Shell 脚本修改后运行：

```bash
bash -n docker/entrypoint-atrust.sh docker/entrypoint-easyconnect.sh docker/entrypoint-qax.sh docker/entrypoint-openvpn.sh docker/reclaim-sts.sh
shellcheck -S error docker/entrypoint-atrust.sh docker/entrypoint-easyconnect.sh docker/entrypoint-qax.sh docker/entrypoint-openvpn.sh docker/reclaim-sts.sh
```

## Mock 测试

终端一启动服务：

```bash
./zig-out/bin/atrust-cli serve --backend atrust --mock-sdk \
  --web-port 18080 --socks-port 18081 --http-proxy-port 18082
```

终端二执行认证流程：

```bash
export ATRUST_API=http://127.0.0.1:18080
./zig-out/bin/atrust-cli login --server https://vpn.example.com -u alice-captcha -p secret
./zig-out/bin/atrust-cli captcha 4829
./zig-out/bin/atrust-cli sms --send
./zig-out/bin/atrust-cli sms 123456
```

用户名包含 `captcha`、`totp`、`radius`、`sso` 或 `qr` 时，Mock 会分别触发对应认证阶段。也可以把 `--backend` 改为 `easyconnect`、`qax` 或 `openvpn`。OpenVPN 后端需要真实 `.ovpn` 配置，不能使用 `--mock-sdk`。
