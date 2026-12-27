FROM --platform=$BUILDPLATFORM ubuntu:22.04 AS builder

ARG ZIG_VERSION=0.17.1
ARG BUILDARCH=amd64
ARG TARGETARCH=amd64

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

RUN case "${BUILDARCH}" in \
      amd64) ZIG_ARCH=x86_64 ;; \
      arm64) ZIG_ARCH=aarch64 ;; \
      *) echo "Unsupported build arch: ${BUILDARCH}" && exit 1 ;; \
    esac \
    && curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz" -o /tmp/zig.tar.xz \
    && mkdir -p /opt/zig \
    && tar -xf /tmp/zig.tar.xz -C /opt/zig --strip-components=1 \
    && rm -f /tmp/zig.tar.xz

ENV PATH="/opt/zig:${PATH}"

WORKDIR /build
COPY build.zig build.zig.zon ./
COPY src ./src

RUN case "${TARGETARCH}" in \
      amd64) ZIG_TARGET=x86_64-linux-gnu.2.35 ;; \
      arm64) ZIG_TARGET=aarch64-linux-gnu.2.35 ;; \
      *) echo "Unsupported target arch: ${TARGETARCH}" && exit 1 ;; \
    esac \
    && zig build -Doptimize=ReleaseSafe -Dtarget="${ZIG_TARGET}"


FROM ubuntu:22.04

LABEL org.opencontainers.image.source="https://github.com/BenLocal/atrust-cli" \
      org.opencontainers.image.description="Headless Sangfor aTrust and EasyConnect CLI, Web UI, and SOCKS5/HTTP proxy" \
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
COPY docker/entrypoint.sh /usr/local/bin/atrust-entrypoint.sh
COPY docker/packages /opt/packages

RUN chmod +x /usr/local/bin/atrust-cli /usr/local/bin/atrust-entrypoint.sh

# If the user placed the official aTrust .deb into docker/packages/ at build time, install it now.
RUN sh -c 'set -e; for f in /opt/packages/*.deb; do [ -e "$f" ] || continue; dpkg -i "$f" || (apt-get update && apt-get install -f -y && rm -rf /var/lib/apt/lists/*); done'

ENV ATRUST_WEB_LISTEN=0.0.0.0 \
    ATRUST_WEB_PORT=8080 \
    ATRUST_SOCKS_LISTEN=0.0.0.0 \
    ATRUST_SOCKS_PORT=1080 \
    ATRUST_HTTP_PROXY_LISTEN=0.0.0.0 \
    ATRUST_HTTP_PROXY_PORT=8118 \
    ATRUST_SDK_PATH=/usr/share/sangfor/aTrust/resources/bin/libaTrustSDK.so

EXPOSE 8080 1080 8118 6080

ENTRYPOINT ["/usr/local/bin/atrust-entrypoint.sh"]
CMD []
