FROM --platform=$BUILDPLATFORM ubuntu:22.04 AS builder

ARG ZIG_VERSION=0.17.1
ARG BUILDARCH
ARG TARGETARCH

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

RUN ARCH="${BUILDARCH:-$(dpkg --print-architecture)}" \
    && case "${ARCH}" in \
      amd64) ZIG_ARCH=x86_64 ;; \
      arm64) ZIG_ARCH=aarch64 ;; \
      *) echo "Unsupported build arch: ${ARCH}" && exit 1 ;; \
    esac \
    && curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz" -o /tmp/zig.tar.xz \
    && mkdir -p /opt/zig \
    && tar -xf /tmp/zig.tar.xz -C /opt/zig --strip-components=1 \
    && rm -f /tmp/zig.tar.xz

ENV PATH="/opt/zig:${PATH}"

WORKDIR /build
COPY build.zig build.zig.zon ./
COPY src ./src

RUN ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "${ARCH}" in \
      amd64) ZIG_TARGET=x86_64-linux-gnu.2.35 ;; \
      arm64) ZIG_TARGET=aarch64-linux-gnu.2.35 ;; \
      *) echo "Unsupported target arch: ${ARCH}" && exit 1 ;; \
    esac \
    && zig build -Doptimize=ReleaseSafe -Dtarget="${ZIG_TARGET}"


FROM ubuntu:22.04 AS easyconnect

LABEL org.opencontainers.image.source="https://github.com/BenLocal/atrust-cli" \
      org.opencontainers.image.description="Headless Sangfor EasyConnect CLI, Web UI, and SOCKS5/HTTP proxy" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    iproute2 \
    iptables \
    kmod \
    libssl3 \
    net-tools \
    procps \
    psmisc \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/zig-out/bin/atrust-cli /usr/local/bin/atrust-cli
COPY docker/entrypoint-easyconnect.sh /usr/local/bin/atrust-entrypoint.sh
COPY docker/packages/easyconnect /opt/packages

RUN chmod +x /usr/local/bin/atrust-cli /usr/local/bin/atrust-entrypoint.sh

# If the user placed the official EasyConnect .deb into docker/packages/easyconnect/ at build time, install it now.
RUN sh -c 'set -e; for f in /opt/packages/*.deb; do [ -e "$f" ] || continue; dpkg -i "$f" || (apt-get update && apt-get install -f -y && rm -rf /var/lib/apt/lists/*); done'

ENV ATRUST_BACKEND=easyconnect \
    ECAGENT_PORT=54530 \
    ATRUST_WEB_LISTEN=0.0.0.0 \
    ATRUST_WEB_PORT=8080 \
    ATRUST_SOCKS_LISTEN=0.0.0.0 \
    ATRUST_SOCKS_PORT=1080 \
    ATRUST_HTTP_PROXY_LISTEN=0.0.0.0 \
    ATRUST_HTTP_PROXY_PORT=8118

EXPOSE 8080 1080 8118

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${ATRUST_WEB_PORT:-8080}/healthz" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/atrust-entrypoint.sh"]
CMD []


FROM ubuntu:22.04 AS atrust

LABEL org.opencontainers.image.source="https://github.com/BenLocal/atrust-cli" \
      org.opencontainers.image.description="Headless Sangfor aTrust CLI, Web UI, and SOCKS5/HTTP proxy" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    gosu \
    iproute2 \
    iptables \
    kmod \
    procps \
    libasound2 \
    libcairo2 \
    libdbus-1-3 \
    libexpat1 \
    libgbm1 \
    libgtk-3-0 \
    libnspr4 \
    libnss3 \
    libpango-1.0-0 \
    libproxy1v5 \
    libx11-6 \
    libxcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxext6 \
    libxfixes3 \
    libxrandr2 \
    libxss1 \
    libxtst6 \
    novnc \
    websockify \
    x11vnc \
    xvfb \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -g 1234 sangfor || true \
    && useradd -u 1234 -g 1234 -m -s /bin/bash sangfor || true

COPY --from=builder /build/zig-out/bin/atrust-cli /usr/local/bin/atrust-cli
COPY docker/entrypoint-atrust.sh /usr/local/bin/atrust-entrypoint.sh
COPY docker/packages/atrust /opt/packages

RUN chmod +x /usr/local/bin/atrust-cli /usr/local/bin/atrust-entrypoint.sh

# If the user placed the official aTrust .deb into docker/packages/atrust/ at build time, install it now.
RUN sh -c 'set -e; for f in /opt/packages/*.deb; do [ -e "$f" ] || continue; dpkg -i "$f" || (apt-get update && apt-get install -f -y && rm -rf /var/lib/apt/lists/*); done'

ENV ATRUST_BACKEND=atrust \
    ATRUST_CORE_PORT=54630 \
    ATRUST_STATE_DIR=/var/lib/atrust-cli \
    ATRUST_WEB_LISTEN=0.0.0.0 \
    ATRUST_WEB_PORT=8080 \
    ATRUST_SOCKS_LISTEN=0.0.0.0 \
    ATRUST_SOCKS_PORT=1080 \
    ATRUST_HTTP_PROXY_LISTEN=0.0.0.0 \
    ATRUST_HTTP_PROXY_PORT=8118

EXPOSE 8080 1080 8118 6080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${ATRUST_WEB_PORT:-8080}/healthz" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/atrust-entrypoint.sh"]
CMD []


FROM ubuntu:22.04 AS qax

LABEL org.opencontainers.image.source="https://github.com/BenLocal/atrust-cli" \
      org.opencontainers.image.description="Headless QiAnXin (Legendsec) VPN CLI, Web UI, and SOCKS5/HTTP proxy" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive

# sts invokes ifconfig and /sbin/route, so net-tools is required.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    iproute2 \
    net-tools \
    procps \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/zig-out/bin/atrust-cli /usr/local/bin/atrust-cli
COPY docker/entrypoint-qax.sh /usr/local/bin/atrust-entrypoint.sh
COPY docker/reclaim-sts.sh /usr/local/bin/reclaim-sts
COPY docker/packages/qax /opt/packages

RUN chmod +x /usr/local/bin/atrust-cli /usr/local/bin/atrust-entrypoint.sh /usr/local/bin/reclaim-sts

# If the user placed the official QiAnXin VPN .deb into docker/packages/qax/ at build time, extract its 5 minimal runtime files now.
RUN sh -c 'set -e; \
    for deb in /opt/packages/*.deb; do \
        [ -e "$deb" ] || continue; \
        d="$(mktemp -d)"; \
        dpkg-deb -x "$deb" "$d"; \
        for f in usr/sbin/vpncore usr/sbin/sts usr/lib/libgm3000.1.0.so usr/lib/libes_3000gm.so.1.0.0 etc/vpn_client/Info.plist; do \
            if [ -e "$d/$f" ]; then install -D -m 0755 "$d/$f" "/$f"; fi; \
        done; \
        [ -e /etc/vpn_client/Info.plist ] && chmod 0644 /etc/vpn_client/Info.plist || true; \
        rm -rf "$d"; \
        ldconfig; \
    done'

ENV ATRUST_BACKEND=qax \
    QAX_CONTROL_PORT=36000 \
    ATRUST_WEB_LISTEN=0.0.0.0 \
    ATRUST_WEB_PORT=8080 \
    ATRUST_SOCKS_LISTEN=0.0.0.0 \
    ATRUST_SOCKS_PORT=1080 \
    ATRUST_HTTP_PROXY_LISTEN=0.0.0.0 \
    ATRUST_HTTP_PROXY_PORT=8118

EXPOSE 8080 1080 8118

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${ATRUST_WEB_PORT:-8080}/healthz" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/atrust-entrypoint.sh"]
CMD []


FROM ubuntu:22.04 AS openvpn

LABEL org.opencontainers.image.source="https://github.com/BenLocal/atrust-cli" \
      org.opencontainers.image.description="Headless OpenVPN CLI, Web UI, and SOCKS5/HTTP proxy" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    iproute2 \
    openvpn \
    procps \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/zig-out/bin/atrust-cli /usr/local/bin/atrust-cli
COPY docker/entrypoint-openvpn.sh /usr/local/bin/atrust-entrypoint.sh

RUN chmod +x /usr/local/bin/atrust-cli /usr/local/bin/atrust-entrypoint.sh \
    && mkdir -p /etc/openvpn/client

ENV ATRUST_BACKEND=openvpn \
    OPENVPN_CONFIG=/etc/openvpn/client/client.ovpn \
    ATRUST_WEB_LISTEN=0.0.0.0 \
    ATRUST_WEB_PORT=8080 \
    ATRUST_SOCKS_LISTEN=0.0.0.0 \
    ATRUST_SOCKS_PORT=1080 \
    ATRUST_HTTP_PROXY_LISTEN=0.0.0.0 \
    ATRUST_HTTP_PROXY_PORT=8118

EXPOSE 8080 1080 8118

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${ATRUST_WEB_PORT:-8080}/healthz" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/atrust-entrypoint.sh"]
CMD []
