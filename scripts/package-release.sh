#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 4 ]; then
    echo "Usage: $0 <version> <arch: amd64|arm64> <binary_path> <out_dir>" >&2
    exit 2
fi

RAW_VERSION="$1"
ARCH="$2"
BINARY_PATH="$3"
OUT_DIR="$4"

VERSION="${RAW_VERSION#v}"
if [ -z "$VERSION" ]; then
    echo "ERROR: empty version" >&2
    exit 2
fi

case "$ARCH" in
    amd64 | arm64) ;;
    *)
        echo "ERROR: unsupported arch '$ARCH' (expected amd64 or arm64)" >&2
        exit 2
        ;;
esac

if [ ! -x "$BINARY_PATH" ]; then
    echo "ERROR: binary not found or not executable: $BINARY_PATH" >&2
    exit 2
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$OUT_DIR"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/atrust-pkg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# 1. Standalone .tar.gz archive
TAR_NAME="atrust-cli-${VERSION}-linux-${ARCH}"
TAR_STAGE="$WORK/$TAR_NAME"
mkdir -p "$TAR_STAGE"
install -m 0755 "$BINARY_PATH" "$TAR_STAGE/atrust-cli"
install -m 0644 "$REPO_ROOT/README.md" "$TAR_STAGE/README.md"
install -m 0644 "$REPO_ROOT/.env.example" "$TAR_STAGE/.env.example"
if [ -f "$REPO_ROOT/LICENSE" ]; then
    install -m 0644 "$REPO_ROOT/LICENSE" "$TAR_STAGE/LICENSE"
fi
tar -C "$WORK" -czf "$OUT_DIR/${TAR_NAME}.tar.gz" "$TAR_NAME"

# 2. Debian/Ubuntu .deb package
DEB_STAGE="$WORK/deb"
mkdir -p \
    "$DEB_STAGE/DEBIAN" \
    "$DEB_STAGE/usr/bin" \
    "$DEB_STAGE/etc/atrust-cli" \
    "$DEB_STAGE/lib/systemd/system" \
    "$DEB_STAGE/usr/share/doc/atrust-cli"

install -m 0755 "$BINARY_PATH" "$DEB_STAGE/usr/bin/atrust-cli"
install -m 0644 "$REPO_ROOT/.env.example" "$DEB_STAGE/etc/atrust-cli/atrust-cli.env.example"
install -m 0644 "$REPO_ROOT/README.md" "$DEB_STAGE/usr/share/doc/atrust-cli/README.md"
if [ -f "$REPO_ROOT/LICENSE" ]; then
    install -m 0644 "$REPO_ROOT/LICENSE" "$DEB_STAGE/usr/share/doc/atrust-cli/copyright"
fi

cat >"$DEB_STAGE/lib/systemd/system/atrust-cli.service" <<'EOF'
[Unit]
Description=Sangfor aTrust / EasyConnect Headless CLI & Proxy Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/atrust-cli/env
ExecStart=/usr/bin/atrust-cli serve
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$DEB_STAGE/lib/systemd/system/atrust-cli.service"

cat >"$DEB_STAGE/DEBIAN/control" <<EOF
Package: atrust-cli
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: benshi <807629978@qq.com>
Depends: libc6 (>= 2.31)
Recommends: libssl3 | libssl1.1
Homepage: https://github.com/BenLocal/atrust-cli
Description: Headless Sangfor aTrust and EasyConnect CLI, Web UI, and proxy
 Lightweight Zig daemon that talks directly to Sangfor aTrust portals and
 local aTrustCore (for aTrust) or EasyConnect portals and local ECAgent over
 HTTPS, exposing a zero-dependency Web verification UI and fail-closed
 SOCKS5/HTTP proxies.
EOF
chmod 0644 "$DEB_STAGE/DEBIAN/control"

DEB_PATH="$OUT_DIR/atrust-cli_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$DEB_STAGE" "$DEB_PATH" >/dev/null

echo "Packaged: $OUT_DIR/${TAR_NAME}.tar.gz"
echo "Packaged: $DEB_PATH"
