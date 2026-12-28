#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
cd "$(dirname "$0")/../../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/dev" "$tmp/proc"
tools="${KSRC:-$HOME/unkernel-linux}/tools"
objects=()
for unit in bpf ringbuf libbpf libbpf_utils; do
    cc -O2 -ffunction-sections -fdata-sections -I"$tools/lib/bpf" -I"$tools/include" \
        -I"$tools/include/uapi" -include "$tools/include/linux/compiler.h" \
        -c "$tools/lib/bpf/$unit.c" -o "$tmp/$unit.o"
    objects+=("$tmp/$unit.o")
done
cc -static -O2 -Wall -Wextra -Werror -Iguest/src/test -I"$tools/lib/bpf" \
    -I"$tools/include/uapi" native/tests/native-proxy/ebpf.c guest/src/test/kwbpf.c \
    guest/src/test/kwring.c -Wl,--gc-sections "${objects[@]}" -o "$tmp/ebpf"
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
            echo "PASS native BPF $image cpus=$cpus $mode"
        done
    done
done
