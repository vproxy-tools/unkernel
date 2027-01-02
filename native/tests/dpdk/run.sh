#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail

cd "$(dirname "$0")/../../.."
build=${UK_DPDK_BUILD:-native/build/dpdk}
suite=prototype cpus=2 workers=1
while (($#)); do
    case "$1" in
        --suite) suite=${2:?missing suite} ;;
        --cpus) cpus=${2:?missing CPU count} ;;
        --workers) workers=${2:?missing worker list} ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift 2
done
[[ $suite =~ ^(prototype|plugin|isolation|smoke|coexist|polling|buffers|faults|xdp|lifecycle|perf)$ && $cpus =~ ^[1-9][0-9]*$ ]] || {
    echo "usage: $0 --suite prototype|plugin|isolation|smoke|coexist|polling|buffers|faults|xdp|lifecycle|perf --cpus 2 --workers 1" >&2
    exit 2
}
if [[ $workers =~ ^([1-9][0-9]*)-([1-9][0-9]*)$ ]]; then
    args=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}")
    ((args[1] == args[0] + 1)) || { echo "expected two adjacent workers" >&2; exit 2; }
elif [[ $workers =~ ^[1-9][0-9]*(,[1-9][0-9]*)?$ ]]; then
    IFS=, read -r -a args <<< "$workers"
else
    echo "invalid prototype worker list: $workers" >&2
    exit 2
fi
for cpu in "${args[@]}"; do
    ((cpu < cpus)) || { echo "worker $cpu outside vCPU range" >&2; exit 2; }
done

out=$(mktemp -d "${TMPDIR:-/tmp}/uk-dpdk.XXXXXXXX")
echo "DPDK test report: $out"
# Confirm a missing installation is rejected, even on a DPDK build machine.
if PKG_CONFIG_LIBDIR="$out" PKG_CONFIG_PATH= cmake -S native -B "$out/missing" \
    -DUK_DPDK=ON >"$out/missing.log" 2>&1 || ! grep -q libdpdk "$out/missing.log"; then
    cat "$out/missing.log" >&2
    exit 1
fi
echo "PASS missing libdpdk rejected"
cmake -S native -B "$build" -DCMAKE_BUILD_TYPE=Release -DUK_DPDK=ON
if [[ $suite == prototype ]]; then
    cmake --build "$build" --target uk_dpdk_test --parallel 4
    cmd=(30 "$build/Release/uk_dpdk_test" "$cpus" "${args[@]}")
else
    cmake --build "$build" --target uk_dpdk_topology --parallel 4
    kernel=vmlinux-smp.elf
    if [[ $(uname -m) == x86_64 ]]; then kernel=vmlinux-hybrid-smp.elf; fi
    export UK_DP_BASE=${UK_DP_BASE:-$PWD/native/build/base.cpio}
    export UK_DP_KERNEL=${UK_DP_KERNEL:-$PWD/native/build/$kernel}
    export UK_DP_DLL="$(realpath "$build")/Release/libunkernel.so"
    export UK_DP_CPUS="$cpus" UK_DP_WORKERS="$workers" UK_DP_PROBE="$out/probe"
    mkdir "$UK_DP_PROBE"
    (cd hosts/go; go build -o "$out/unkernel" ./cmd/unkernel)
fi
if [[ $suite == plugin ]]; then
    cmd=(240 python3 native/tests/dpdk/plugin.py "$out/unkernel" "$UK_DP_DLL"
        "$(dirname "$UK_DP_DLL")/libunkernel_dpdk.so" "$UK_DP_KERNEL" "$UK_DP_BASE")
elif [[ $suite == isolation ]]; then
    "${ZIG:-zig}" cc -target aarch64-linux-musl -static -s -O2 \
        native/tests/dpdk/affinity.c -o "$UK_DP_PROBE/affinity"
    (cd hosts/go; go test -c -tags uk_dpdk_trace -o "$out/isolate.test" .)
    python3 native/tests/dpdk/reject.py "$out/unkernel"
    for fault in bind extra; do
        timeout -k 5 20 "$build/Release/uk_dpdk_topology" "$UK_DP_KERNEL" "$UK_DP_BASE" "$fault" \
            2>&1 | tee "$out/$fault.log"
        grep -q 'vcpu=1 .*startup failed' "$out/$fault.log"
    done
    grep -q 'outside management CPU set' "$out/extra.log"
    cmd=(145 "$out/isolate.test" -test.run '^TestDPDK(Config|Isolation)$' -test.v)
elif [[ $suite != prototype ]]; then
    "${ZIG:-zig}" cc -target aarch64-linux-musl -static -s -O2 -ffunction-sections \
        -Wl,--gc-sections -Iguest/src/test native/tests/dpdk/guest.c guest/src/test/kwbpf.c \
        -o "$UK_DP_PROBE/guest"
    cmd=(510 python3 native/tests/dpdk/network.py "$suite" "$out" "${#args[@]}")
    if [[ $suite == perf ]]; then
        cmake --build "$build" --target uk_dpdk_test --parallel 4
        UK_DP_PEER_SECONDS=${UK_DP_SECONDS:-30} timeout -k 3 180 \
            "$build/Release/uk_dpdk_test" "$cpus" "${args[@]}" 2>&1 | tee "$out/peer.log"
        "${ZIG:-zig}" cc -target aarch64-linux-musl -static -s -O2 -ffunction-sections \
            -Wl,--gc-sections -Iguest/src/test native/tests/dpdk/perf.c -o "$UK_DP_PROBE/perf"
        cmd=(1800 python3 native/tests/dpdk/perf.py "$out")
    fi
    if [[ $suite == xdp ]]; then
        "${ZIG:-zig}" cc -target aarch64-linux-musl -static -s -O2 -ffunction-sections \
            -Wl,--gc-sections -Iguest/src/test native/tests/dpdk/xdp.c \
            guest/src/test/kwbpf.c guest/src/test/kwxsk.c -o "$UK_DP_PROBE/xdp"
    fi
    if [[ $suite == buffers ]]; then
        cc -std=c11 -Wall -Wextra -Werror -Inative native/dpdk/map.c native/tests/dpdk/map.c -o "$out/map"
        "$out/map"
    fi
    if [[ $suite == faults ]]; then
        cmake --build "$build" --target uk_dpdk_tx_test --parallel 4
        timeout -k 3 20 "$build/Release/uk_dpdk_tx_test" 2>&1 | tee "$out/tx.log"
    fi
    if [[ $suite == polling ]]; then
        cmd=(510 python3 native/tests/dpdk/polling.py "$out" "${args[@]}")
    fi
fi

status=0
timeout -k 5 "${cmd[@]}" 2>&1 |
    tee "$out/$suite.log" || status=$?
printf '{"suite":"%s","arch":"%s","cpus":%s,"workers":"%s","exit":%d}\n' \
    "$suite" "$(uname -m)" "$cpus" "$workers" "$status" | tee "$out/result.json"
exit "$status"
