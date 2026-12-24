# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check close_range table separation, shared offsets and inheritance after fork."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'
script = """
set -ex
ip link set lo up
mkdir /tmp/unshare
cd /tmp/unshare
/rx/unshare guest
test "$(cat data)" = abcd
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def direct(app):
    with tempfile.TemporaryDirectory() as folder:
        result = subprocess.run([app.resolve(), 'direct'], cwd=folder,
                                capture_output=True, timeout=15)
        if result.returncode or result.stdout != b'PASS-UNSHARE\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr))
        assert (Path(folder) / 'data').read_bytes() == b'abcd'
    print('PASS', os.uname().machine, 'direct Linux CLOSE_RANGE_UNSHARE')


def check(cpus):
    from limits import counters, idle
    idle()
    names = ('thread_creates', 'thread_reports', 'thread_failures',
             'runtime_opens', 'runtime_closes')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(out / 'unshare', folder)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{folder}:/rx:rx',
               '--timeout', '45s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'unshare-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-UNSHARE', b'tasks 0', b'slots 0', b'buffers 0',
                b'pending 0', b'runtime_objects 0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    # One shared-table worker plus a thread blocked in accept.
    assert delta['thread_creates'] == delta['thread_reports'] == 2, delta
    assert not delta['thread_failures'], delta
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 5, delta
    print('PASS', kernel, 'CLOSE_RANGE_UNSHARE', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'unshare')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'unshare')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
