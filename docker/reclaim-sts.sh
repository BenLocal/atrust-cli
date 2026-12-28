#!/usr/bin/env bash
set -euo pipefail

mode="${1:---dry-run}"
case "$mode" in
    --dry-run|--apply) ;;
    *)
        echo "Usage: reclaim-sts [--dry-run|--apply]" >&2
        exit 2
        ;;
esac

rows="$(ps -eo pid,comm,etimes | awk '$2=="sts" {print $1, $3}' | sort -k2,2n || true)"
recent="$(printf '%s\n' "$rows" | head -2 | awk '{print $1}')"
oldest="$(printf '%s\n' "$rows" | tail -1 | awk '{print $1}')"
established="$(ss -tnpH state established 2>/dev/null || true)"

is_unused_sts() {
    local pid="$1"
    [ "$(cat "/proc/$pid/comm" 2>/dev/null || true)" = "sts" ] || return 1
    local fd target
    for fd in /proc/"$pid"/fd/*; do
        [ -e "$fd" ] || continue
        target="$(readlink "$fd" 2>/dev/null)" || return 1
        case "$target" in
            /dev/net/tun) return 1 ;;
        esac
    done
    return 0
}

count=0
while read -r pid age; do
    [ -n "$pid" ] || continue
    [ "$age" -gt 600 ] || continue
    [ "$pid" != "$oldest" ] || continue
    case " $(printf '%s' "$recent" | tr '\n' ' ') " in
        *" $pid "*) continue ;;
    esac
    if printf '%s\n' "$established" | grep -q "pid=$pid,"; then
        continue
    fi
    [ -r "/proc/$pid/status" ] || continue
    identity="$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null || true)"
    [ -n "$identity" ] || continue
    is_unused_sts "$pid" || continue

    # Skip processes with a custom SIGTERM handler so route cleanup handlers are not interrupted.
    mask="$(awk '/^SigCgt:/{print $2}' "/proc/$pid/status" 2>/dev/null || true)"
    [ -n "$mask" ] || continue
    low="$(printf '%s' "$mask" | sed 's/.*\(....\)$/\1/')"
    [ $((0x$low & 0x4000)) -eq 0 ] || continue
    [ "$(cat "/proc/$pid/comm" 2>/dev/null || true)" = "sts" ] || continue

    if [ "$mode" = "--apply" ]; then
        current="$(ss -tnpH state established 2>/dev/null)" || exit 1
        if printf '%s\n' "$current" | grep -q "pid=$pid,"; then
            continue
        fi
        is_unused_sts "$pid" || continue
        [ "$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null || true)" = "$identity" ] || continue
        kill -TERM "$pid" || continue
    fi
    count=$((count + 1))
done <<ROWS
$rows
ROWS

total_before="$(printf '%s\n' "$rows" | awk 'NF {n++} END {print n+0}')"
printf 'mode=%s candidates=%s total_before=%s\n' "$mode" "$count" "$total_before"
