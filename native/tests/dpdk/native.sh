#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Run as the authorized non-root user on a host with unkernel.ko loaded.
set -euo pipefail
cd "$(dirname "$0")/../../.."
if [[ $EUID == 0 || ! -w /proc/unkernel ]]; then
    echo "Native-Only test requires non-root access to /proc/unkernel" >&2
    exit 1
fi
out=$(mktemp -d "${TMPDIR:-/tmp}/uk-native-dpdk.XXXXXXXX")
echo "Native affinity report: $out"
root="$out/root"
mkdir -p "$root"/{dev,proc,sys,tmp,run}
cc -static -O2 -Wall -Wextra -Werror native/tests/dpdk/affinity.c -o "$root/affinity"
cc -static -O2 -Wall -Wextra -Werror native/tests/native-proxy/ping-stats.c -o "$root/ping-stats"
(cd hosts/go; go build -o "$out/unkernel" ./cmd/unkernel)
build=${UK_DPDK_BUILD:-native/build/dpdk}
run() {
    timeout -k 5 100 "$out/unkernel" --dll "$build/Release/libunkernel.so" \
    --kernel "${UK_DP_KERNEL:-native/build/vmlinux-smp.elf}" --cpus 4 \
    --dpdk-workers 2-3 --dpdk-port ring:pair0 --boot-log --no-net \
    --no-tty-daemon --stdio pipes --syscall-mount "$root:/:rx" \
    -- "$@" </dev/null
}
run /affinity 3 0 61 2>&1 | tee "$out/native.log"
grep -q 'PASS guest fork exec socket affinity mask=0x3' "$out/native.log"
run /ping-stats dpdk0 2>&1 | tee "$out/network.log"
grep -q 'PASS native DPDK UDP' "$out/network.log"
