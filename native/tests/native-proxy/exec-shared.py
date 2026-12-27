# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify shared-table clone restrictions and multithreaded exec rollback."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
expected = b'PASS-SHARED-REJECTED\n'
script = """
set -ex
mkdir /tmp/exec-shared
cd /tmp/exec-shared
printf abcd >data
printf side >side
/rx/parent /rx /plain guest
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def prepare(folder, binaries, guest):
    rx, plain = Path(folder) / 'rx', Path(folder) / 'plain'
    rx.mkdir()
    plain.mkdir()
    helper = 'exec-shared-emu'
    if not guest and os.uname().machine == 'x86_64':
        helper = 'exec-shared-reference'
    shutil.copy(binaries / helper, plain / 'target')
    for name in ('parent', 'target', 'busy'):
        shutil.copy(binaries / 'exec-shared', rx / name)
    return rx, plain


def direct(binaries):
    with tempfile.TemporaryDirectory() as folder:
        rx, plain = prepare(folder, binaries, False)
        (Path(folder) / 'data').write_bytes(b'abcd')
        result = subprocess.run([rx / 'parent', rx, plain], cwd=folder,
                                capture_output=True, timeout=20)
        if result.returncode or result.stdout != expected:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    print('PASS', os.uname().machine, 'direct Linux exec-shared harness')


def check(cpus):
    from limits import counters, idle
    idle()
    before = counters(('reexecs', 'emu_waits', 'reexec_failures', 'thread_creates',
                       'thread_reports', 'runtime_opens', 'runtime_closes'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        rx, plain = prepare(folder, out, True)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{rx}:/rx:rx', '--syscall-mount', f'{plain}:/plain:r',
               '--timeout', '45s', '--no-net', '--exec', script]
        with (rx / 'busy').open('r+b'):
            result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'exec-shared-{cpus}.log').write_bytes(result.stdout + result.stderr)
        stats = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n'
        if result.returncode or result.stdout != expected + stats:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    idle()
    after = counters(before)
    delta = {name: after[name] - before[name] for name in before}
    assert not delta['reexecs'] and not delta['emu_waits'], delta
    assert delta['reexec_failures'] == 2, delta
    assert delta['thread_creates'] == delta['thread_reports'] == 1, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] > 0, delta
    print('PASS', kernel, 'shared-table clone and multithreaded exec rollback', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out)
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
