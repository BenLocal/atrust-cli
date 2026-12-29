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
    pkill -x aTrustXtunnel-64 2>/dev/null || true
    pkill -x aTrustAgent 2>/dev/null || true
}

proc_alive() {
    local pattern="$1"
    local pid="${2:-}"
    { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; } || pgrep -f "$pattern" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

if [ "${ATRUST_MOCK_SDK:-0}" = "1" ]; then
    echo "[entrypoint] Starting atrust-cli in --mock-sdk mode (backend=atrust)"
    exec /usr/local/bin/atrust-cli serve --backend atrust --mock-sdk "$@"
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

CORE_MARKER="/usr/share/sangfor/aTrust/resources/bin/aTrustAgent"
install_deb_if_needed "$CORE_MARKER"

if [ ! -e "$CORE_MARKER" ]; then
    echo "[entrypoint] ERROR: aTrustAgent not found at $CORE_MARKER" >&2
    echo "[entrypoint] Place your official Sangfor aTrust .deb into docker/packages/atrust/ or set ATRUST_MOCK_SDK=1 for local testing." >&2
    exit 1
fi

export LD_LIBRARY_PATH="/usr/share/sangfor/aTrust:/usr/share/sangfor/aTrust/resources/bin:/usr/share/sangfor/aTrust/resources/lib:${LD_LIBRARY_PATH:-}"

init_sangfor_runtime_dirs() {
    mkdir -p \
        /usr/share/sangfor/.aTrust/bin \
        /usr/share/sangfor/.aTrust/tmp \
        /usr/share/sangfor/.aTrust/var/run/plugin-daemon \
        /usr/share/sangfor/.aTrust/var/run/plugins/aTrustCore \
        /usr/share/sangfor/.aTrust/var/run/plugins/aTrustTunnel \
        /usr/share/sangfor/.aTrust/var/conf \
        /usr/share/sangfor/.aTrust/Crash \
        /usr/share/sangfor/.aTrust/iddbase \
        /usr/share/sangfor/.aTrust/database \
        /root/.aTrust/logs \
        /home/sangfor/.aTrust/logs

    rm -f /usr/share/sangfor/.aTrust/sapp-aTrustAgent* /usr/share/sangfor/.aTrust/var/run/aTrust*

    printf '%s' "${ATRUST_CORE_PORT:-54630}" > /usr/share/sangfor/.aTrust/var/run/httpserver
    printf '55630' > /usr/share/sangfor/.aTrust/var/run/eventbus
    printf '56630' > /usr/share/sangfor/.aTrust/var/run/plugin-daemon/thrift
    printf '56641' > /usr/share/sangfor/.aTrust/var/run/plugins/aTrustCore/thrift
    printf '56652' > /usr/share/sangfor/.aTrust/var/run/plugins/aTrustTunnel/thrift

    chmod -R 777 /usr/share/sangfor/.aTrust
    chown -R sangfor:sangfor /home/sangfor/.aTrust
}

init_sangfor_runtime_dirs

DAEMON_PID=""
CORE_PID=""
if [ -x /usr/share/sangfor/aTrust/resources/bin/aTrustAgent ]; then
    if ! pgrep -f "plugin-daemon" >/dev/null 2>&1; then
        echo "[entrypoint] Starting aTrustAgent plugin-daemon..."
        /usr/share/sangfor/aTrust/resources/bin/aTrustAgent --plugin plugin-daemon --plugin-cmd '|' >/var/log/atrust-daemon.log 2>&1 &
        DAEMON_PID=$!
        PIDS+=("$DAEMON_PID")
        sleep 2
    fi

    if ! pgrep -f "aTrustCore" >/dev/null 2>&1; then
        echo "[entrypoint] Starting aTrustCore as sangfor..."
        gosu sangfor /usr/share/sangfor/aTrust/resources/bin/aTrustAgent --plugin plugins/aTrustCore --enable-http --enable-event-center >/var/log/atrust-core.log 2>&1 &
        CORE_PID=$!
        PIDS+=("$CORE_PID")
        core_ready=0
        for _i in $(seq 30); do
            if (echo >/dev/tcp/127.0.0.1/"${ATRUST_CORE_PORT:-54630}") >/dev/null 2>&1; then
                core_ready=1
                break
            fi
            if ! proc_alive "plugin-daemon" "${DAEMON_PID:-}"; then
                echo "[entrypoint] ERROR: aTrustAgent plugin-daemon exited during startup" >&2
                tail -n 30 /var/log/atrust-daemon.log >&2 || true
                exit 1
            fi
            if ! proc_alive "aTrustCore" "${CORE_PID:-}"; then
                echo "[entrypoint] ERROR: aTrustCore exited during startup" >&2
                tail -n 30 /var/log/atrust-core.log >&2 || true
                exit 1
            fi
            sleep 0.5
        done
        if [ "$core_ready" != "1" ]; then
            echo "[entrypoint] ERROR: timed out waiting for aTrustCore port ${ATRUST_CORE_PORT:-54630}" >&2
            tail -n 30 /var/log/atrust-daemon.log >&2 || true
            tail -n 30 /var/log/atrust-core.log >&2 || true
            exit 1
        fi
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

echo "[entrypoint] Checking aTrustCore & libssl..."
/usr/local/bin/atrust-cli sdk-check --backend atrust --core-port "${ATRUST_CORE_PORT:-54630}"

mkdir -p "${ATRUST_STATE_DIR:-/var/lib/atrust-cli}"

echo "[entrypoint] Launching atrust-cli serve --backend atrust..."
/usr/local/bin/atrust-cli serve --backend atrust --core-port "${ATRUST_CORE_PORT:-54630}" "$@" &
MAIN_PID=$!
PIDS+=("$MAIN_PID")

while kill -0 "$MAIN_PID" 2>/dev/null; do
    if ! proc_alive "plugin-daemon" "${DAEMON_PID:-}"; then
        echo "[entrypoint] ERROR: aTrustAgent plugin-daemon exited unexpectedly; stopping daemon for container restart" >&2
        tail -n 30 /var/log/atrust-daemon.log >&2 || true
        kill "$MAIN_PID" 2>/dev/null || true
        wait "$MAIN_PID" 2>/dev/null || true
        exit 1
    fi
    if ! proc_alive "aTrustCore" "${CORE_PID:-}"; then
        echo "[entrypoint] ERROR: aTrustCore exited unexpectedly; stopping daemon for container restart" >&2
        tail -n 30 /var/log/atrust-core.log >&2 || true
        kill "$MAIN_PID" 2>/dev/null || true
        wait "$MAIN_PID" 2>/dev/null || true
        exit 1
    fi
    sleep 5
done

wait "$MAIN_PID"
