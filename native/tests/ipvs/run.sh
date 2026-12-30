#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Boot a fresh native Guest. Only coexist needs access to host loopback.
set -euo pipefail
cd "$(dirname "$0")/../../.."
: "${KSRC:=$HOME/unkernel-linux}"
: "${UK_IPVS_OUT:=$(mktemp -d)}"
: "${UK_IPVS_HOST:=native/build/unkernel}"
: "${UK_IPVS_DLL:=native/build/unix/Release/libunkernel.so}"
: "${UK_IPVS_INITRD:=native/build/base.cpio}"
: "${UK_IPVS_CPUS:=4}"
case "$(uname -m)" in
    x86_64) kernel=native/build/vmlinux-hybrid-smp.elf ;;
    aarch64) kernel=native/build/vmlinux-smp.elf ;;
    *) echo "Requires Linux x86-64 Hybrid or AArch64" >&2; exit 2 ;;
esac
out=$(realpath -m "$UK_IPVS_OUT")
echo "Guest logs and helpers in $out"
mkdir -p "$out"/{include/linux,probe}
cp "$KSRC/include/uapi/linux/ip_vs.h" "$out/include/linux/"
for name in fnatctl socket policy; do
    zig cc -target aarch64-linux-musl -static -O2 -s -Wall -Wextra -Werror \
        -I"$out/include" "native/tests/ipvs/$name.c" -o "$out/probe/$name"
done
cp native/tests/ipvs/{guest,extra}.sh "$out/probe/"
net=(--no-net)
arg=${1:-}
case "${1:-}" in
    ""|pressure|lifecycle|routes|compat|wire|churn|diagnostic|timers|modes|cleanup|off|evict|table) ;;
    pool)
        net+=(--cmdline "console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0 ip_vs.conn_pool_size=65")
        ;;
    coexist)
        # BusyBox configures IPIP via the tunl0 fallback device.
        net=(--allow-host-loopback --cmdline "console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0")
        http=$(mktemp -d "$out/http.XXXXXXXX")
        python3 native/tests/ipvs/management.py "$http" >"$http/server.log" 2>&1 &
        pid=$!
        trap 'kill "$pid" 2>/dev/null || true' EXIT
        for i in {1..100}; do
            [[ -f $http/port-$pid ]] && break
            sleep .05
        done
        arg+=" $(cat "$http/port-$pid")"
        ;;
    *) echo "usage: $0 [pressure|lifecycle|coexist|compat|routes|wire|churn|diagnostic|timers|modes|cleanup|off|evict|table|pool]" >&2; exit 2 ;;
esac
timeout -k 5 230 "$UK_IPVS_HOST" --dll "$UK_IPVS_DLL" --kernel "${UK_IPVS_KERNEL:-$kernel}" \
    --initrd "$UK_IPVS_INITRD" --distro none --cpus "$UK_IPVS_CPUS" "${net[@]}" \
    --memory 1024 --user root --boot-log --mount "$out/probe:/u:ro" \
    --exec "sh /u/guest.sh $arg" </dev/null >"$out/guest.log" 2>&1 || {
    tail -60 "$out/guest.log" >&2
    exit 1
}
if grep -E 'WARNING:|BUG:|Kernel panic|Out of memory:' "$out/guest.log"; then exit 1; fi
grep -E '^PASS|^backend peer|^exhausted=' "$out/guest.log"
grep -qx PASS-IPVS-FNAT "$out/guest.log"
