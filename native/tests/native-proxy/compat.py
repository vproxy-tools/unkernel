# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise shared-kernel and Native compatibility on UP and SMP."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
script = r"""
set -ex
rm -f /tmp/compat-seccomp-unexpected
/plain/compat-emu --cross /rx/compat-native
test ! -e /tmp/compat-seccomp-unexpected
/rx/compat-native --native
mkfifo /tmp/emu-ready /tmp/native-ready
/plain/compat-emu reader &
reader=$!
/rx/compat-native writer
wait "$reader"
"""


def direct(app):
    with tempfile.TemporaryDirectory() as folder:
        result = subprocess.run([app.resolve()], cwd=folder, capture_output=True, timeout=30)
        if result.returncode or result.stdout != b'PASS-COMPAT\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr))
    print('PASS', os.uname().machine, 'direct Linux compatibility')


def check(cpus):
    from limits import counters, idle
    idle()
    before = counters(('runtime_opens', 'runtime_closes'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'bin').mkdir()
        (root / 'plain').mkdir()
        shutil.copy(out / 'compat-native', root / 'bin')
        shutil.copy(out / 'compat-emu', root / 'plain')
        (root / 'data').write_bytes(b'A' + bytes(4095))
        os.link(root / 'data', root / 'alias')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/bin:/rx:rx',
               '--syscall-mount', f'{root}/plain:/plain:r',
               '--syscall-mount', f'{root}:/rw:rw',
               '--timeout', '120s', '--no-net', '--exec', script]
        try:
            result = subprocess.run(cmd, capture_output=True, timeout=150)
        except subprocess.TimeoutExpired as error:
            stdout = error.stdout or b''
            stderr = error.stderr or b''
            (out / f'compat-{cpus}.log').write_bytes(stdout + stderr)
            raise AssertionError((error, stdout, stderr[-1600:]))
        (out / f'compat-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout != b'PASS-COMPAT\nPASS-COMPAT\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
        assert (root / 'moved').read_bytes() == b'C' + bytes(4095)
        assert not (root / 'alias').exists()
    idle()
    after = counters(before)
    assert after['runtime_opens'] - before['runtime_opens'] == \
           after['runtime_closes'] - before['runtime_closes'], (before, after)
    print('PASS', kernel, 'EMU and Native compatibility')


def wasm(cpus, node):
    root = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory() as folder:
        mount = Path(folder)
        shutil.copy(out / 'compat-emu', mount)
        cmd = [node, 'js/cli.ts', '--kernel', 'vendor/build/bundle/unkernel.wasm',
               '--distro', 'none', '--cpus', str(cpus), '--no-net',
               '--mount', f'{mount}:/plain', '--timeout', '60',
               '--input', f'{{5}}/plain/compat-emu\\ntest "$(nproc)" -eq {cpus} && echo UK-CPU-OK\\npoweroff -f\\n']
        result = subprocess.run(cmd, cwd=root, capture_output=True, timeout=90)
        (out / f'compat-wasm-{cpus}.log').write_bytes(result.stdout + result.stderr)
        online = re.search(rb'\r?\nUK-CPU-OK\r?\n', result.stdout)
        if result.returncode or b'PASS-COMPAT' not in result.stdout or not online:
            raise AssertionError((result.returncode, result.stdout[-1000:], result.stderr[-1000:]))
    print(f'PASS wasm {"SMP" if cpus > 1 else "UP"} EMU compatibility')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'compat-native')
    parser.add_argument('--wasm', action='store_true')
    parser.add_argument('--node', default=os.environ.get('UK_NODE', 'node'))
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    if args.direct:
        direct(args.direct)
    elif args.wasm:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            wasm(count, args.node)
    else:
        direct(out / 'compat-native')
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
