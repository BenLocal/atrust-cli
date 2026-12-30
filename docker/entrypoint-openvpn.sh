#!/usr/bin/env bash
set -euo pipefail

unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

if [ "${ATRUST_MOCK_SDK:-0}" = "1" ]; then
    echo "[entrypoint] OpenVPN backend does not support --mock-sdk"
    exit 2
fi

config="${OPENVPN_CONFIG:-/etc/openvpn/client/client.ovpn}"
if [ ! -f "$config" ]; then
    echo "[entrypoint] ERROR: OpenVPN profile not found: $config" >&2
    echo "[entrypoint] Mount a client .ovpn file at /etc/openvpn/client/client.ovpn or set OPENVPN_CONFIG." >&2
    exit 1
fi

echo "[entrypoint] Checking OpenVPN executable..."
openvpn --version | head -n 1

echo "[entrypoint] Launching atrust-cli serve --backend openvpn..."
exec /usr/local/bin/atrust-cli serve --backend openvpn --openvpn-config "$config" "$@"
