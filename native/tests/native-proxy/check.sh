#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Run as the authorized runtime user after loading unkernel.
# Kernel arguments are paths relative to the caller's working directory.
set -euo pipefail
out=$(cd "$(dirname "$0")/../../build/native-proxy" && pwd)
test -r /proc/unkernel
if (( ! $# )); then
    base=$out/../vmlinux
    if [[ $(uname -m) == x86_64 ]]; then base+=-hybrid; fi
    set -- "$base.elf" "$base-smp.elf"
fi

check() {
    local kernel=$1 mode=$2 app="$out/app"
    local log="$out/$(basename "$1")-$2.log"
    if [[ $mode == missing ]]; then app=$out/no-such-app; fi
    if [[ $mode == threads-* ]]; then app=$out/threads; fi
    if [[ $mode == threads-early ]]; then app=$out/threads-early; fi
    if ! timeout -k 2 15 "$out/run" "$kernel" "$out/initrd.cpio" "$app" "$mode" >"$log" 2>&1; then
        tail -n 20 "$log"
        return 1
    fi
    echo "PASS $kernel $mode"
    grep -E 'GUEST status=|calls=|crash:' "$log"
}

for kernel in "$@"; do
    # Two sessions with different FD tables and expected outputs.
    check "$kernel" normal &
    pid=$!
    failed=0
    check "$kernel" closed || failed=1
    wait "$pid" || failed=1
    if (( failed )); then exit 1; fi
    for mode in missing kill stop crash threads-early threads-kill threads-stop threads-crash; do
        check "$kernel" "$mode"
    done
done
