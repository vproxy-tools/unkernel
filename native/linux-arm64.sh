#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Run the Linux toolchain on OrbStack. Only the portable ELF/cpio files
# are copied back to the macOS build directory.
set -euo pipefail
cd "$(dirname "$0")/.."
image="${UK_ARM64_IMAGE:-unkernel-arm64}"
cache="${UK_ARM64_CACHE:-unkernel-arm64-$(pwd | cksum | cut -d' ' -f1)}"
target="${1:-all}"
if [[ "$target" == image ]] || ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build --platform linux/arm64 -t "$image" - < native/Dockerfile >&2
    if [[ "$target" == image ]]; then exit 0; fi
fi

out="$PWD/native/build/linux-arm64"
addon="$PWD/hosts/node/build/linux-arm64"
mkdir -p "$out" "$addon"
opts=(--rm --platform linux/arm64 -v "$PWD:/src" -v "$cache:/work"
      -v "$out:/src/native/build" -v "$addon:/src/hosts/node/build"
      -v "$cache-modules:/src/node_modules" -e JOBS -e CONFIG -e LINUX_REPO)
case "$target" in
    test|test-go) opts+=(--cap-add NET_ADMIN --device /dev/net/tun -e UK_TEST_ALPINE_HOST) ;;
esac
case "$target" in
    tap)
        # OrbStack's container subnet is not always routable from macOS.
        # Keep each UDP endpoint stable across the reconnect test.
        exec docker run -d --rm --platform linux/arm64 --cap-add NET_ADMIN --device /dev/net/tun \
            -p 127.0.0.1:14433-14435:14433-14435/udp \
            -v "$PWD/vendor/build:/artifacts:ro" "$image" sleep 1800 ;;
    exec) shift; cmd=("$@") ;;
    *) cmd=(node native/build.mjs "$target") ;;
esac
docker run "${opts[@]}" "$image" "${cmd[@]}"
case "$target" in
    all|kernel) cp "$out"/{vmlinux.elf,base.cpio} native/build/ ;;
esac
case "$target" in
    all|kernel-smp) cp "$out/vmlinux-smp.elf" native/build/ ;;
    m0) cp "$out"/{m0_test.elf,syscall.elf} native/build/ ;;
esac
