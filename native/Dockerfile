# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
FROM ubuntu:26.04
RUN test "$(dpkg --print-architecture)" = arm64 && apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bc bison build-essential ca-certificates clang cmake cpio curl e2fsprogs \
      erofs-utils file flex git iproute2 libelf-dev libssl-dev lld llvm perl \
      python3 qemu-user rsync xz-utils zstd && rm -rf /var/lib/apt/lists/*

# Keep tools independent of the checkout and of the persistent Kbuild volume.
RUN curl -fsSL --retry 4 https://ziglang.org/download/0.16.0/zig-aarch64-linux-0.16.0.tar.xz -o /tmp/zig.tar.xz && \
    echo "ea4b09bfb22ec6f6c6ceac57ab63efb6b46e17ab08d21f69f3a48b38e1534f17  /tmp/zig.tar.xz" | sha256sum -c - && \
    mkdir /opt/zig && tar -xJf /tmp/zig.tar.xz --strip-components=1 -C /opt/zig && rm /tmp/zig.tar.xz
RUN curl -fsSL --retry 4 https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-arm64.tar.xz -o /tmp/node.tar.xz && \
    echo "1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31  /tmp/node.tar.xz" | sha256sum -c - && \
    tar -xJf /tmp/node.tar.xz --strip-components=1 -C /usr/local && rm /tmp/node.tar.xz
RUN curl -fsSL --retry 4 https://go.dev/dl/go1.26.0.linux-arm64.tar.gz -o /tmp/go.tar.gz && \
    echo "bd03b743eb6eb4193ea3c3fd3956546bf0e3ca5b7076c8226334afe6b75704cd  /tmp/go.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/go.tar.gz -C /opt && rm /tmp/go.tar.gz
ENV PATH="/opt/zig:/opt/go/bin:${PATH}" HOME=/work/home \
    KSRC=/work/src/linux-wasm-kernel KW_BUILD=/work/build
WORKDIR /src
CMD ["node", "native/build.mjs", "all"]
