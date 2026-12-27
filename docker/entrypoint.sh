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

BACKEND="${ATRUST_BACKEND:-${VPN_BACKEND:-atrust}}"

if [ "${ATRUST_MOCK_SDK:-0}" = "1" ]; then
    echo "[entrypoint] Starting atrust-cli in --mock-sdk mode (backend=$BACKEND)"
    exec /usr/local/bin/atrust-cli serve --backend "$BACKEND" --mock-sdk "$@"
fi

# Support installing user-supplied .deb mounted at /opt/packages at container start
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

if [ "$BACKEND" = "easyconnect" ]; then
    EC_ROOT="/usr/share/sangfor/EasyConnect"
    EC_BIN="$EC_ROOT/resources/bin"
    EC_CONF="$EC_ROOT/resources/conf"
    ECAGENT_PORT="${ECAGENT_PORT:-54530}"

    install_deb_if_needed "$EC_BIN/ECAgent"
    if [ ! -x "$EC_BIN/ECAgent" ] || [ ! -x "$EC_BIN/CSClient" ] || [ ! -x "$EC_BIN/svpnservice" ]; then
        echo "[entrypoint] ERROR: EasyConnect binaries (ECAgent/CSClient/svpnservice) not found under $EC_BIN" >&2
        echo "[entrypoint] Place your official EasyConnect .deb into docker/packages/ or set ATRUST_MOCK_SDK=1." >&2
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
    PIDS+=($!)
    "$EC_BIN/CSClient" > /var/log/csclient.log 2>&1 &
    PIDS+=($!)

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
    wait "$MAIN_PID"
    exit $?
fi

SDK_PATH="${ATRUST_SDK_PATH:-/usr/share/sangfor/aTrust/resources/bin/libaTrustSDK.so}"
install_deb_if_needed "$SDK_PATH"

if [ ! -f "$SDK_PATH" ]; then
    echo "[entrypoint] ERROR: libaTrustSDK.so not found at $SDK_PATH" >&2
    echo "[entrypoint] Place your official Sangfor aTrust .deb into docker/packages/ or set ATRUST_MOCK_SDK=1 for local testing." >&2
    exit 1
fi

export LD_LIBRARY_PATH="/usr/share/sangfor/aTrust:/usr/share/sangfor/aTrust/resources/bin:/usr/share/sangfor/aTrust/resources/lib:${LD_LIBRARY_PATH:-}"

if [ -x /usr/share/sangfor/aTrust/resources/bin/aTrustAgent ]; then
    if ! pgrep -f "plugin-daemon" >/dev/null 2>&1; then
        echo "[entrypoint] Starting aTrustAgent plugin-daemon..."
        /usr/share/sangfor/aTrust/resources/bin/aTrustAgent --plugin plugin-daemon --plugin-cmd '|' >/var/log/atrust-daemon.log 2>&1 &
        PIDS+=($!)
        sleep 2
    fi

    if ! pgrep -f "aTrustCore" >/dev/null 2>&1; then
        echo "[entrypoint] Starting aTrustCore as sangfor..."
        gosu sangfor /usr/share/sangfor/aTrust/resources/bin/aTrustAgent --plugin plugins/aTrustCore --enable-http --enable-event-center >/var/log/atrust-core.log 2>&1 &
        PIDS+=($!)
        sleep 2
    fi
fi

if [ "${ATRUST_ENABLE_NOVNC:-0}" = "1" ]; then
    echo "[entrypoint] Starting Xvfb + x11vnc + noVNC on :6080..."
    export DISPLAY=:99
    Xvfb :99 -screen 0 1280x800x24 >/var/log/xvfb.log 2>&1 &
    PIDS+=($!)
    sleep 1
    x11vnc -display :99 -forever -nopw -shared -rfbport 5900 >/var/log/x11vnc.log 2>&1 &
    PIDS+=($!)
    websockify --web /usr/share/novnc 6080 localhost:5900 >/var/log/novnc.log 2>&1 &
    PIDS+=($!)
    if [ -x /usr/share/sangfor/aTrust/aTrustTray ]; then
        /usr/share/sangfor/aTrust/aTrustTray --no-sandbox >/var/log/atrust-tray.log 2>&1 &
        PIDS+=($!)
    fi
fi

echo "[entrypoint] Checking SDK symbols..."
/usr/local/bin/atrust-cli sdk-check --backend atrust --sdk "$SDK_PATH"

echo "[entrypoint] Launching atrust-cli serve..."
/usr/local/bin/atrust-cli serve --backend atrust --sdk "$SDK_PATH" "$@" &
MAIN_PID=$!
PIDS+=("$MAIN_PID")
wait "$MAIN_PID"
