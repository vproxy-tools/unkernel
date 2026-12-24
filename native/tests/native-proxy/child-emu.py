# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify Native parent waits and signal delivery after a child enters EMU."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
modes = ('fork', 'vfork', 'spawn', 'term', 'self', 'ignore', 'handler', 'round')
expected = b''.join(f'PASS-{mode}\n'.encode() for mode in modes) + b'PASS-reuse\n' * 10
script = """
set -ex
mkdir /tmp/child-emu
cd /tmp/child-emu
/rx/parent /rx /plain
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats && test "$(cat /proc/kw_native_maps)" = 0; then
        break
    fi
    sleep 0.1
done
cat /proc/kw_native_stats
cat /proc/kw_native_maps
"""


def prepare(folder, binaries, guest):
    rx, plain = Path(folder) / 'rx', Path(folder) / 'plain'
    rx.mkdir()
    plain.mkdir()
    helper = 'child-emu-helper'
    if not guest and os.uname().machine == 'x86_64':
        helper = 'child-emu-reference'
    shutil.copy(binaries / helper, plain / 'helper')
    shutil.copy(binaries / 'child-emu', rx / 'parent')
    native, emu = (Path('/rx'), Path('/plain')) if guest else (rx, plain)
    (rx / 'leave').symlink_to(emu / 'helper')
    (plain / 'back').symlink_to(native / 'parent')
    (rx / 'script').write_text(f'#!{emu}/helper script option\n')
    (rx / 'script').chmod(0o755)
    (rx / 'job').write_text("""#!/bin/sh
set -e
test "$BRIDGE" = 'child side'
test "$PWD" = "$1"
IFS= read -r text <&2
test "$text" = bcde
printf S
IFS= read -r command
test "$command" = go
exit 62
""")
    return rx, plain


def direct(binaries):
    with tempfile.TemporaryDirectory() as folder:
        rx, plain = prepare(folder, binaries, False)
        result = subprocess.run([rx / 'parent', rx, plain],
                                cwd=folder, capture_output=True, timeout=30)
        if result.returncode or result.stdout != expected:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    print('PASS', os.uname().machine, 'direct Linux child waits', *modes, 'reuse')


def check(cpus):
    from limits import counters, idle, task_env
    idle()
    before = counters(('emu_waits', 'reexec_emu', 'reexec_failures', 'guest_signals'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        rx, plain = prepare(folder, out, True)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{rx}:/rx:rx', '--syscall-mount', f'{plain}:/plain:r',
               '--timeout', '60s', '--no-net', '--exec', script]
        # The 18 sequential handoffs must exceed the binding limit.
        result = subprocess.run(cmd, capture_output=True, timeout=75, env=task_env(16))
        (out / f'child-emu-{cpus}.log').write_bytes(result.stdout + result.stderr)
        stats = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n0\n'
        if result.returncode or result.stdout != expected + stats:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    idle()
    after = counters(before)
    delta = {name: after[name] - before[name] for name in before}
    # Only the second return in the round trip already has a waiting Host.
    assert delta == dict(emu_waits=len(modes) + 10, reexec_emu=1,
                         reexec_failures=0, guest_signals=1), delta
    print('PASS', kernel, 'Native parent and EMU children', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out)
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
