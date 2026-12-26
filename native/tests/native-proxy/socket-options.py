# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Compare the guest option probe with an application using the native ABI."""
import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

from limits import counters, idle, out


def check(cpus, emu_only):
    idle()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        kernel = 'vmlinux-smp.elf' if cpus == 2 else 'vmlinux.elf'
        for name in ('socket-options', 'socket-options-emu'):
            shutil.copy(out / name, root / name)
        expected = None
        for mode in (['emu'] if emu_only else ['emu', 'native']):
            before = counters(('runtime_opens', 'runtime_closes'))
            emu = mode == 'emu'
            exe = '/work/socket-options' + ('-emu' if emu else '')
            env_prefix = 'KW_TEST_LINUX_HOST=1' if emu else 'KW_TEST_LINUX_HOST=1 KW_TEST_NATIVE=1'
            cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
                   '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
                   '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
                   '--syscall-mount', f'{root}:/work:' + ('r' if emu else 'rx'),
                   '--syscall-netns=worknet', '--no-net', '--timeout', '30s',
                   '--exec', f'{env_prefix} {exe}']
            proc = subprocess.run(cmd, capture_output=True, timeout=45)
            (out / f'socket-options-{mode}-{cpus}.log').write_bytes(proc.stdout + proc.stderr)
            if proc.returncode or not proc.stdout.endswith(b'PASS-OPTIONS\n'):
                raise AssertionError((mode, proc.returncode, proc.stdout, proc.stderr[-900:]))
            idle()
            after = counters(before.keys())
            delta = after['runtime_opens'] - before['runtime_opens']
            assert delta == after['runtime_closes'] - before['runtime_closes']
            if emu:
                assert delta == 0
                expected = proc.stdout
            else:
                assert delta > 0 and proc.stdout == expected, (delta, expected, proc.stdout)
            print('PASS', kernel, mode, proc.stdout.splitlines()[0].decode())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--emu-only', action='store_true')
    args = parser.parse_args()
    for cpus in (1, 2):
        check(cpus, args.emu_only)
