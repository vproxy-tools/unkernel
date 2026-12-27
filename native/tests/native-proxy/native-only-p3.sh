#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
cd "$(dirname "$0")/../../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/dev" "$tmp/proc"
cc -static -pthread -Wall -Wextra -Werror -O2 native/tests/native-proxy/native-abi.c -o "$tmp/abi"
python3 - <<'PY'
from pathlib import Path
import platform
import struct
import subprocess

build = Path('native/build')
x64 = platform.machine() == 'x86_64'
for cpus, suffix in [(1, ''), (2, '-smp')]:
    default = build / f'vmlinux{suffix}.elf'
    hybrid = build / f'vmlinux-hybrid{suffix}.elf' if x64 else default
    for image in {default, hybrid}:
        if image != default and not image.exists():
            continue
        data = image.read_bytes()
        note = data.index(b'UNKERNEL\0') + 12
        arch, flags = struct.unpack_from('<II', data, note + 8)
        assert arch == (1 if x64 else 2) and bool(flags & 1) == (cpus == 2)
        assert bool(flags & (1 << 13)) == bool(flags & (1 << 14)) == (x64 and image == default)
    if x64:
        p = subprocess.run([build / 'unkernel-go', '--kernel', default, '--cpus', str(cpus),
                            '--distro', 'none', '--no-net', '--exec', 'true'],
                           capture_output=True, timeout=10)
        assert p.returncode != 0 and b'kernel has no emulator' in p.stderr, p
    if hybrid.exists():
        p = subprocess.run([build / 'unkernel-go', '--cpus', str(cpus), '--distro', 'none',
                            '--no-net', '--user', 'root', '--exec', 'echo HYBRID-OK'],
                           capture_output=True, timeout=25)
        assert not p.returncode and b'HYBRID-OK' in p.stdout, p
    print('PASS kernel ABI and mode selection', default.name)
PY
for cpus in 1 2; do
    run=(native/build/unkernel-go --no-net --no-tty-daemon --stdio pipes --cpus "$cpus"
         --syscall-mount "$tmp:/:rx" -- /abi)
    "${run[@]}" </dev/null
    hybrid=native/build/vmlinux-hybrid
    if (( cpus > 1 )); then hybrid+=-smp; fi
    if [[ $(uname -m) == x86_64 && -f $hybrid.elf ]]; then
        # Exercise the same x86-64 calls through the arm64 UAPI adapters.
        native/build/unkernel-go --kernel "$hybrid.elf" --cpus "$cpus" --no-net \
            --no-tty-daemon --stdio pipes --syscall-mount "$tmp:/:rx" -- /abi </dev/null
    fi
    for caller in leader worker; do
        timeout -k 5 20 "${run[@]}" "$caller" </dev/null
        echo "PASS native multithreaded exec caller=$caller cpus=$cpus"
    done
    for expected in 0 0 0 0 0 0 0 0 42 125; do
        status=0
        "${run[@]}" "$expected" </dev/null || status=$?
        if [[ $status != "$expected" ]]; then
            echo "exit_group($expected) returned $status with $cpus CPUs" >&2
            exit 1
        fi
    done
    echo "PASS native exit_group with blocked threads cpus=$cpus"
done
