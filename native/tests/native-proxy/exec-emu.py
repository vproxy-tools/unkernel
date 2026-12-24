# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify EMU parent wait semantics across Native and EMU image replacements."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
modes = ('plain', 'links', 'script', 'shell', 'empty', 'repeat', 'signal')
expected = b''.join(f'PASS-{mode}\n'.encode() for mode in modes)
script = """
set -ex
mkdir /tmp/exec-emu
cd /tmp/exec-emu
/plain/controller parent /rx /plain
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
    helper = 'exec-emu'
    if not guest and os.uname().machine == 'x86_64':
        helper = 'exec-emu-reference'
    shutil.copy(binaries / helper, plain / 'controller')
    shutil.copy(binaries / 'exec-emu-native', rx / 'native')
    native, emu = (Path('/rx'), Path('/plain')) if guest else (rx, plain)
    # Both crossings start on the opposite mount. The final ELF chooses
    # the execution mode even if the path was a symlink or a script.
    (plain / 'enter').symlink_to(native / 'tool')
    (rx / 'tool').symlink_to('native')
    (rx / 'leave').symlink_to(emu / 'back')
    (plain / 'back').symlink_to('controller')
    (rx / 'script').write_text(f'#!{emu}/controller script option\n')
    (rx / 'shell').write_text("""#!/bin/sh
set -e
test "$0" = "$5/shell"
test "$$" = "$2"
test "$PWD" = "$4/work"
test "$STAGE" = 'to emu'
export SHELL_RAN=yes
exec "$6/controller" "$@"
""")
    (rx / 'script').chmod(0o755)
    (rx / 'shell').chmod(0o755)
    return rx, plain


def direct(binaries):
    with tempfile.TemporaryDirectory() as folder:
        rx, plain = prepare(folder, binaries, False)
        result = subprocess.run([plain / 'controller', 'parent', rx, plain],
                                cwd=folder, capture_output=True, timeout=20)
        if result.returncode or result.stdout != expected:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    print('PASS', os.uname().machine, 'direct Linux exec', *modes)


def check(cpus):
    from limits import counters, idle
    idle()
    before = counters(('reexec_emu', 'reexec_failures'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        rx, plain = prepare(folder, out, True)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{rx}:/rx:rx', '--syscall-mount', f'{plain}:/plain:r',
               '--timeout', '60s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=75)
        (out / f'exec-emu-{cpus}.log').write_bytes(result.stdout + result.stderr)
        stats = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n0\n'
        if result.returncode or result.stdout != expected + stats:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
    idle()
    after = counters(before)
    delta = {name: after[name] - before[name] for name in before}
    # Each case returns once, except repeat which returns three times.
    # The plain case retries with a live, then a waitable child.
    assert delta == dict(reexec_emu=len(modes) + 2, reexec_failures=2), delta
    print('PASS', kernel, 'EMU to Native and back', *modes, delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out)
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
