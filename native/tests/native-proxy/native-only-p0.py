#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify P0 Native-Only rootfs mounting and cross-distro dynamic linking (musl + glibc)."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def read_counters():
    base = Path('/sys/module/unkernel/parameters')
    out = {}
    for p in base.iterdir():
        try:
            out[p.name] = int(p.read_text().strip())
        except Exception:
            pass
    return out


def run_distro(cli, dll, kernel, rootfs_dir, distro_kind, cpus, readonly=False):
    before = read_counters()
    with tempfile.TemporaryDirectory(prefix=f'uk-p0-{distro_kind}-') as tmp:
        work = Path(tmp) / 'rootfs'
        shutil.copytree(rootfs_dir, work, symlinks=True)

        if distro_kind == 'musl':
            script = """#!/bin/sh
set -e
echo "P0_DISTRO_START musl"
test "$$" -eq 1
uname -a
grep PRETTY_NAME /etc/os-release
apk --version
ls /dev/null /dev/console /proc/self/maps >/dev/null
"""
            if not readonly:
                script += """echo hello_musl > /p0_orig
ln /p0_orig /p0_link
test "$(cat /p0_link)" = "hello_musl"
touch -d '2025-01-02 03:04:05' /p0_orig
stat -c '%Y %h' /p0_orig | grep -q '^1735787045 2$'
df -k / | tail -n 1
rm -f /p0_orig /p0_link
"""
            else:
                script += """if touch /p0_should_fail 2>/dev/null; then exit 77; fi
df -k / | tail -n 1
"""
            script += "echo P0_DISTRO_PASS musl\nexec sleep 0.1\n"
        else:
            script = """#!/bin/sh
set -e
echo "P0_DISTRO_START glibc"
test "$$" -eq 1
uname -a
grep PRETTY_NAME /etc/os-release
dpkg --version | head -n 1
ldd /bin/ls | grep -E 'libc\\.so\\.6'
ls /dev/null /dev/console /proc/self/maps >/dev/null
"""
            if not readonly:
                script += """echo hello_glibc > /p0_orig
ln /p0_orig /p0_link
test "$(cat /p0_link)" = "hello_glibc"
touch -d '2025-01-02 03:04:05' /p0_orig
stat -c '%Y %h' /p0_orig | grep -q '^1735787045 2$'
df -k / | tail -n 1
rm -f /p0_orig /p0_link
"""
            else:
                script += """if touch /p0_should_fail 2>/dev/null; then exit 77; fi
df -k / | tail -n 1
"""
            script += "echo P0_DISTRO_PASS glibc\nexec sleep 0.1\n"

        test_sh = work / 'p0test.sh'
        test_sh.write_text(script)
        test_sh.chmod(0o755)

        mode = 'rx' if readonly else 'x'
        cmd = [
            str(cli),
            '--dll', str(dll),
            '--kernel', str(kernel),
            '--cpus', str(cpus),
            '--native-only',
            '--no-net',
            '--console',
            '--syscall-mount', f'{work}:/:{mode}',
            '--init', '/bin/sh',
            '--', '/p0test.sh',
        ]
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        out = res.stdout.decode('utf-8', 'replace') + res.stderr.decode('utf-8', 'replace')
        marker = f'P0_DISTRO_PASS {distro_kind}'
        if marker not in out:
            print(out[-3000:], file=sys.stderr)
            raise AssertionError(f'{distro_kind} cpus={cpus} ro={readonly} failed (rc={res.returncode})')

    after = read_counters()
    d_runtime = after.get('runtime_opens', 0) - before.get('runtime_opens', 0)
    d_hb = after.get('host_backed_mmaps', 0) - before.get('host_backed_mmaps', 0)
    d_faults = after.get('guest_faults', 0) - before.get('guest_faults', 0)
    d_reexec_emu = after.get('reexec_emu', 0) - before.get('reexec_emu', 0)
    assert d_runtime == 0, f'Host /lib leak! runtime_opens delta={d_runtime}'
    assert d_hb > 0, f'Expected direct host-backed mmaps > 0, got {d_hb}'
    assert d_faults == 0, f'Expected zero guest_faults, got {d_faults}'
    assert d_reexec_emu == 0, f'Expected zero reexec_emu, got {d_reexec_emu}'
    assert after.get('bindings', 0) == 0, after
    assert after.get('sessions', 0) == 0, after
    assert after.get('pidns_active', 0) == 0, after
    print(f'PASS native-only-p0 distro={distro_kind} cpus={cpus} ro={readonly} '
          f'host_backed_mmaps=+{d_hb} runtime_opens=+0 guest_faults=+0')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cli', required=True)
    p.add_argument('--dll', required=True)
    p.add_argument('--up', required=True)
    p.add_argument('--smp', required=True)
    p.add_argument('--musl-rootfs', required=True)
    p.add_argument('--glibc-rootfs', required=True)
    args = p.parse_args()

    for cpus, krn in [(1, args.up), (2, args.smp)]:
        run_distro(args.cli, args.dll, krn, args.musl_rootfs, 'musl', cpus, readonly=False)
        run_distro(args.cli, args.dll, krn, args.musl_rootfs, 'musl', cpus, readonly=True)
        run_distro(args.cli, args.dll, krn, args.glibc_rootfs, 'glibc', cpus, readonly=False)
        run_distro(args.cli, args.dll, krn, args.glibc_rootfs, 'glibc', cpus, readonly=True)

    print('ALL P0 NATIVE-ONLY TESTS PASSED!')


if __name__ == '__main__':
    main()
