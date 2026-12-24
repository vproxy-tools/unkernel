# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify shared runtime file descriptions, replacement and descriptor limits."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
script = """
set -ex
mkdir /tmp/dup
cd /tmp/dup
/rx/runtime-dup guest regular
(ulimit -n 16 && /rx/runtime-dup guest limit)
test "$(cat data)" = 'Gues!'
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def direct(app):
    with tempfile.TemporaryDirectory() as folder:
        for mode, line in [('regular', b'PASS-RUNTIME-DUP\n'), ('limit', b'PASS-RUNTIME-LIMIT\n')]:
            result = subprocess.run([app.resolve(), 'direct', mode], cwd=folder,
                                    capture_output=True, timeout=15)
            if result.returncode or result.stdout != line:
                raise AssertionError((mode, result.returncode, result.stdout, result.stderr))
            assert (Path(folder) / 'data').read_bytes() == b'Gues!'
    print('PASS', os.uname().machine, 'direct Linux runtime duplication and limits')


def check(cpus):
    from limits import counters, idle
    idle()
    names = ('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes',
             'thread_creates', 'thread_reports', 'thread_failures')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(out / 'runtime-dup', folder)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx',
               '--timeout', '45s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'runtime-dup-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-RUNTIME-DUP', b'PASS-RUNTIME-LIMIT', b'tasks 0', b'slots 0',
                b'buffers 0', b'pending 0', b'runtime_objects 0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    assert delta['guest_installs'] == delta['guest_closes'] > 0, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 20, delta
    assert delta['thread_creates'] == delta['thread_reports'] == 1, delta
    assert not delta['thread_failures'], delta
    print('PASS', kernel, 'mixed runtime and Guest descriptors', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'runtime-dup')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'runtime-dup')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
