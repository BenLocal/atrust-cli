#!/usr/bin/env bash
set -euo pipefail

# Never route VPN portal/agent traffic through ambient proxy variables.
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

PIDS=()
VPNCORE=/usr/sbin/vpncore
VPNCORE_LOG=/var/log/vpncore.log
PROXY_INFO_FILE=/tmp/sp_proxy_info
QAX_CONTROL_PORT="${QAX_CONTROL_PORT:-36000}"

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    pkill -x vpncore 2>/dev/null || true
    pkill -f "$VPNCORE" 2>/dev/null || true
}

vpncore_alive() {
    { [ -n "${VPNCORE_PID:-}" ] && kill -0 "$VPNCORE_PID" 2>/dev/null; } || pgrep -x vpncore >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

if [ "${ATRUST_MOCK_SDK:-0}" = "1" ]; then
    echo "[entrypoint] Starting atrust-cli in --mock-sdk mode (backend=qax)"
    exec /usr/local/bin/atrust-cli serve --backend qax --mock-sdk "$@"
fi

extract_qax_deb_minimal() {
    local deb="$1"
    local stage_dir
    stage_dir="$(mktemp -d)"
    dpkg-deb -x "$deb" "$stage_dir"
    local f
    for f in \
        usr/sbin/vpncore \
        usr/sbin/sts \
        usr/lib/libgm3000.1.0.so \
        usr/lib/libes_3000gm.so.1.0.0 \
        etc/vpn_client/Info.plist; do
        if [ -e "$stage_dir/$f" ]; then
            install -D -m 0755 "$stage_dir/$f" "/$f"
        fi
    done
    if [ -e /etc/vpn_client/Info.plist ]; then
        chmod 0644 /etc/vpn_client/Info.plist || true
    fi
    rm -rf "$stage_dir"
    ldconfig
}

if [ ! -x "$VPNCORE" ] || [ ! -x /usr/sbin/sts ]; then
    for deb in /opt/packages/*.deb; do
        [ -e "$deb" ] || continue
        echo "[entrypoint] Extracting minimal QAX runtime from $deb ..."
        extract_qax_deb_minimal "$deb"
    done
fi

if [ ! -x "$VPNCORE" ] || [ ! -x /usr/sbin/sts ]; then
    echo "[entrypoint] ERROR: /usr/sbin/vpncore or /usr/sbin/sts not found." >&2
    echo "[entrypoint] Place your official QiAnXin VPN .deb into docker/packages/qax/ or set ATRUST_MOCK_SDK=1." >&2
    exit 1
fi

rm -f -- "$PROXY_INFO_FILE"
if [ -s "$VPNCORE_LOG" ]; then
    mv -- "$VPNCORE_LOG" "${VPNCORE_LOG}.$(date +%s).previous"
fi
touch "$VPNCORE_LOG"

echo "[entrypoint] Starting QiAnXin vpncore..."
(
    cd /
    exec "$VPNCORE" >> "$VPNCORE_LOG" 2>&1
) &
VPNCORE_PID=$!
PIDS+=("$VPNCORE_PID")

vpncore_ready=0
for _i in $(seq 60); do
    if (echo >/dev/tcp/127.0.0.1/"$QAX_CONTROL_PORT") >/dev/null 2>&1; then
        if [ -s "$PROXY_INFO_FILE" ] || grep -qaE 'sp_proxy_port is [0-9]+|Listening tcpv4 succeeded: 127\.0\.0\.1:[0-9]+' "$VPNCORE_LOG" 2>/dev/null; then
            vpncore_ready=1
            break
        fi
    fi
    if [ "$_i" -gt 2 ] && ! vpncore_alive; then
        echo "[entrypoint] ERROR: vpncore exited unexpectedly" >&2
        tail -n 30 "$VPNCORE_LOG" >&2 || true
        exit 1
    fi
    sleep 0.5
done
if [ "$vpncore_ready" != "1" ]; then
    echo "[entrypoint] ERROR: timed out waiting for vpncore control port $QAX_CONTROL_PORT" >&2
    tail -n 30 "$VPNCORE_LOG" >&2 || true
    exit 1
fi

echo "[entrypoint] Checking QiAnXin vpncore..."
/usr/local/bin/atrust-cli sdk-check --backend qax --qax-control-port "$QAX_CONTROL_PORT"

echo "[entrypoint] Launching atrust-cli serve --backend qax..."
/usr/local/bin/atrust-cli serve --backend qax --qax-control-port "$QAX_CONTROL_PORT" "$@" &
MAIN_PID=$!
PIDS+=("$MAIN_PID")

tick_counter=0
while kill -0 "$MAIN_PID" 2>/dev/null; do
    if ! vpncore_alive; then
        echo "[entrypoint] ERROR: vpncore exited unexpectedly; stopping daemon for container restart" >&2
        kill "$MAIN_PID" 2>/dev/null || true
        wait "$MAIN_PID" 2>/dev/null || true
        exit 1
    fi
    tick_counter=$((tick_counter + 5))
    if [ "$tick_counter" -ge 300 ]; then
        tick_counter=0
        /usr/local/bin/reclaim-sts --apply >/dev/null 2>&1 || true
    fi
    sleep 5
done

wait "$MAIN_PID"
