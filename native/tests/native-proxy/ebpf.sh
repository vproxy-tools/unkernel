#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
cd "$(dirname "$0")/../../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/dev" "$tmp/proc" "$tmp/tmp"
tools="${KSRC:-$HOME/unkernel-linux}/tools"
objects=()
for unit in bpf ringbuf libbpf libbpf_utils; do
    cc -O2 -ffunction-sections -fdata-sections -I"$tools/lib/bpf" -I"$tools/include" \
        -I"$tools/include/uapi" -include "$tools/include/linux/compiler.h" \
        -c "$tools/lib/bpf/$unit.c" -o "$tmp/$unit.o"
    objects+=("$tmp/$unit.o")
done
cc -static -O2 -Wall -Wextra -Werror -Iguest/src/test -I"$tools/lib/bpf" \
    -I"$tools/include/uapi" -idirafter "$tools/include" native/tests/native-proxy/ebpf.c guest/src/test/kwbpf.c \
    guest/src/test/kwring.c guest/src/test/kwhooks.c guest/src/test/kwxdp.c guest/src/test/kwxsk.c guest/src/test/kwmaps.c \
    -Wl,--gc-sections "${objects[@]}" -o "$tmp/ebpf"
maps=/sys/module/unkernel/parameters/active_maps
before=$(<"$maps")
UK_XDP_BUILD="$PWD/native/build" UK_XDP_ROOT="$tmp" UNKERNEL_SO="$PWD/native/build/unix/Release/libunkernel.so" \
    go -C hosts/go test -count=1 -v -run '^TestNative(XDP|XSK)$' .
# The XSK process intentionally leaves a socket and five VMAs at exit.
for i in {1..100}; do
    if [[ $(<"$maps") == "$before" ]]; then break; fi
    sleep 0.02
done
test "$(<"$maps")" = "$before"
echo "PASS native XSK VM teardown"
images=(vmlinux)
if [[ $(uname -m) == x86_64 ]]; then images+=(vmlinux-hybrid); fi
for image in "${images[@]}"; do
    for cpus in 1 2; do
        suffix=
        if (( cpus > 1 )); then suffix=-smp; fi
        for mode in interp jit; do
            opts=()
            if [[ $mode == jit ]]; then opts+=(--allow-bpf-jit); fi
            timeout -k 5 30 native/build/unkernel-go --dll native/build/unix/Release/libunkernel.so \
                --kernel "native/build/$image$suffix.elf" \
                --cpus "$cpus" --no-net --no-tty-daemon --stdio pipes --syscall-mount "$tmp:/:rx" \
                "${opts[@]}" -- /ebpf "$mode" </dev/null
            if [[ $(uname -m) != x86_64 || $image == vmlinux-hybrid ]]; then
                timeout -k 5 65 native/build/unkernel-go --dll native/build/unix/Release/libunkernel.so \
                    --kernel "native/build/$image$suffix.elf" --initrd native/build/base.cpio \
                    --cpus "$cpus" --no-net --distro none --user root --syscall-mount "$tmp:/rx:rx" \
                    --syscall-netns=worknet "${opts[@]}" --exec \
                    "set -e; /usr/bin/kwtest bpf-direct $mode; /rx/ebpf direct $mode" </dev/null
            fi
            echo "PASS native BPF $image cpus=$cpus $mode"
        done
    done
done
