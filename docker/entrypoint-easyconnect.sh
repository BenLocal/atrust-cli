#!/usr/bin/env bash
set -euo pipefail

# Never route Sangfor portal/agent traffic through ambient proxy variables.
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT INT TERM

if [ "${ATRUST_MOCK_SDK:-0}" = "1" ]; then
    echo "[entrypoint] Starting atrust-cli in --mock-sdk mode (backend=easyconnect)"
    exec /usr/local/bin/atrust-cli serve --backend easyconnect --mock-sdk "$@"
fi

install_deb_if_needed() {
    local marker="$1"
    if [ ! -e "$marker" ]; then
        for deb in /opt/packages/*.deb; do
            [ -e "$deb" ] || continue
            echo "[entrypoint] Installing $deb ..."
            dpkg -i "$deb" || (apt-get update && apt-get install -f -y && rm -rf /var/lib/apt/lists/*)
        done
    fi
}

EC_ROOT="/usr/share/sangfor/EasyConnect"
EC_BIN="$EC_ROOT/resources/bin"
EC_CONF="$EC_ROOT/resources/conf"
ECAGENT_PORT="${ECAGENT_PORT:-54530}"

install_deb_if_needed "$EC_BIN/ECAgent"
if [ ! -x "$EC_BIN/ECAgent" ] || [ ! -x "$EC_BIN/CSClient" ] || [ ! -x "$EC_BIN/svpnservice" ]; then
    echo "[entrypoint] ERROR: EasyConnect binaries (ECAgent/CSClient/svpnservice) not found under $EC_BIN" >&2
    echo "[entrypoint] Place your official EasyConnect .deb into docker/packages/easyconnect/ or set ATRUST_MOCK_SDK=1." >&2
    exit 1
fi

export LD_LIBRARY_PATH="$EC_ROOT:$EC_ROOT/resources/lib64:${LD_LIBRARY_PATH:-}"
rm -f "$EC_CONF/ECDomainFile"

echo "[entrypoint] Starting EasyConnect ECAgent..."
"$EC_BIN/ECAgent" > /var/log/ecagent.log 2>&1 &
ECAGENT_PID=$!
PIDS+=("$ECAGENT_PID")

for _i in $(seq 40); do
    if grep -qE "cms client connect failed|ECDomainFile domain socket connect failed" /var/log/ecagent.log 2>/dev/null; then
        break
    fi
    sleep 0.25
done

kill -STOP "$ECAGENT_PID" 2>/dev/null || true
pkill -9 -x svpnservice CSClient 2>/dev/null || true
"$EC_BIN/svpnservice" -h "$EC_ROOT/resources" > /var/log/svpnservice.log 2>&1 &
SVPN_PID=$!
PIDS+=("$SVPN_PID")
"$EC_BIN/CSClient" > /var/log/csclient.log 2>&1 &
CSCLIENT_PID=$!
PIDS+=("$CSCLIENT_PID")

for _i in $(seq 60); do
    [ -e "$EC_CONF/ECDomainFile" ] && break
    sleep 0.1
done
kill -CONT "$ECAGENT_PID" 2>/dev/null || true

for _i in $(seq 40); do
    if (echo >/dev/tcp/127.0.0.1/"$ECAGENT_PORT") >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
done

echo "[entrypoint] Checking EasyConnect ECAgent..."
/usr/local/bin/atrust-cli sdk-check --backend easyconnect --ecagent-port "$ECAGENT_PORT"

echo "[entrypoint] Launching atrust-cli serve --backend easyconnect..."
/usr/local/bin/atrust-cli serve --backend easyconnect --ecagent-port "$ECAGENT_PORT" "$@" &
MAIN_PID=$!
PIDS+=("$MAIN_PID")

while kill -0 "$MAIN_PID" 2>/dev/null; do
    for pair in "ECAgent:$ECAGENT_PID" "svpnservice:$SVPN_PID" "CSClient:$CSCLIENT_PID"; do
        name="${pair%%:*}"
        pid="${pair#*:}"
        if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
            echo "[entrypoint] ERROR: $name (pid $pid) exited unexpectedly; stopping daemon for container restart" >&2
            kill "$MAIN_PID" 2>/dev/null || true
            wait "$MAIN_PID" 2>/dev/null || true
            exit 1
        fi
    done
    sleep 5
done

wait "$MAIN_PID"
