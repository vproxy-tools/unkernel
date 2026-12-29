#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Run with the matching module loaded. The default NAT backend supplies eth0.
set -euo pipefail
cd "$(dirname "$0")/../../.."
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir "$root/dev" "$root/proc"
cc -static -O2 -Wall -Wextra -Werror native/tests/native-proxy/ping-stats.c -o "$root/check"
images=(vmlinux)
if [[ $(uname -m) == x86_64 ]]; then images+=(vmlinux-hybrid); fi
for image in "${images[@]}"; do
    for cpus in 1 2; do
        suffix=
        if ((cpus == 2)); then suffix=-smp; fi
        echo "Testing $image cpus=$cpus"
        native/build/unkernel-go --dll native/build/unix/Release/libunkernel.so \
            --kernel "native/build/$image$suffix.elf" --cpus "$cpus" --timeout 20s \
            --no-tty-daemon --stdio pipes --syscall-mount "$root:/:rx" -- /check </dev/null
    done
done
