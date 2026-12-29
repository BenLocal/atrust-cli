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
    pkill -x svpnservice 2>/dev/null || true
    pkill -x CSClient 2>/dev/null || true
    pkill -x ECAgent 2>/dev/null || true
}

proc_alive() {
    local name="$1"
    local pid="${2:-}"
    { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; } || pgrep -x "$name" >/dev/null 2>&1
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

stage_host_runtime_if_needed() {
    local host_root="${EASYCONNECT_HOST_ROOT:-/opt/easyconnect-host}"
    if [ -x "$EC_BIN/ECAgent" ] && [ -x "$EC_BIN/CSClient" ] && [ -x "$EC_BIN/svpnservice" ]; then
        return 0
    fi
    if [ ! -x "$host_root/resources/bin/ECAgent" ]; then
        return 0
    fi

    echo "[entrypoint] Staging EasyConnect runtime from $host_root into $EC_ROOT..."
    mkdir -p "$EC_BIN" "$EC_CONF" "$EC_ROOT/resources/logs" "$EC_ROOT/resources/user_cert"

    local f
    for f in ECAgent CSClient svpnservice ca.crt cert.crt; do
        if [ -e "$host_root/resources/bin/$f" ]; then
            cp -a "$host_root/resources/bin/$f" "$EC_BIN/$f"
        fi
    done

    for d in shell lang; do
        if [ -d "$host_root/resources/$d" ] && [ ! -e "$EC_ROOT/resources/$d" ]; then
            cp -a "$host_root/resources/$d" "$EC_ROOT/resources/$d"
        fi
    done

    if [ -d "$host_root/resources/user_cert" ]; then
        cp -a "$host_root/resources/user_cert/." "$EC_ROOT/resources/user_cert/" 2>/dev/null || true
    fi

    if [ -d "$host_root/resources/lib64" ] && [ ! -e "$EC_ROOT/resources/lib64" ]; then
        ln -s "$host_root/resources/lib64" "$EC_ROOT/resources/lib64"
    fi

    for f in "$host_root/resources/conf/"*.xml "$host_root/resources/conf/"*.ini "$host_root/resources/conf/easy_connect.json"; do
        [ -e "$f" ] || continue
        cp -a "$f" "$EC_CONF/"
    done

    if [ -e "$host_root/version" ] && [ ! -e "$EC_ROOT/version" ]; then
        cp -a "$host_root/version" "$EC_ROOT/version"
    fi
}

EC_ROOT="/usr/share/sangfor/EasyConnect"
EC_BIN="$EC_ROOT/resources/bin"
EC_CONF="$EC_ROOT/resources/conf"
ECAGENT_PORT="${ECAGENT_PORT:-54530}"

install_deb_if_needed "$EC_BIN/ECAgent"
stage_host_runtime_if_needed
if [ ! -x "$EC_BIN/ECAgent" ] || [ ! -x "$EC_BIN/CSClient" ] || [ ! -x "$EC_BIN/svpnservice" ]; then
    echo "[entrypoint] ERROR: EasyConnect binaries (ECAgent/CSClient/svpnservice) not found under $EC_BIN" >&2
    echo "[entrypoint] Place your official EasyConnect .deb into docker/packages/easyconnect/, mount host EasyConnect at /opt/easyconnect-host:ro, or set ATRUST_MOCK_SDK=1." >&2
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
pkill -9 -x svpnservice 2>/dev/null || true
pkill -9 -x CSClient 2>/dev/null || true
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

ecagent_ready=0
for _i in $(seq 40); do
    if (echo >/dev/tcp/127.0.0.1/"$ECAGENT_PORT") >/dev/null 2>&1; then
        ecagent_ready=1
        break
    fi
    if ! proc_alive ECAgent "$ECAGENT_PID"; then
        echo "[entrypoint] ERROR: ECAgent exited during startup" >&2
        tail -n 30 /var/log/ecagent.log >&2 || true
        exit 1
    fi
    sleep 0.25
done
if [ "$ecagent_ready" != "1" ]; then
    echo "[entrypoint] ERROR: timed out waiting for ECAgent port $ECAGENT_PORT" >&2
    tail -n 30 /var/log/ecagent.log >&2 || true
    exit 1
fi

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
        if ! proc_alive "$name" "$pid"; then
            echo "[entrypoint] ERROR: $name (pid $pid) exited unexpectedly; stopping daemon for container restart" >&2
            kill "$MAIN_PID" 2>/dev/null || true
            wait "$MAIN_PID" 2>/dev/null || true
            exit 1
        fi
    done
    sleep 5
done

wait "$MAIN_PID"
