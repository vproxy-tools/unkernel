# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise concurrent replacement of live images and rollback after write denial."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out

commands = """
set -ex
cd {root}
pids=''
for i in 1 2 3 4 5 6 7 8; do
    ./stay 0 "$i" &
    pids="$pids $!"
done
for pid in $pids; do wait "$pid"; done
"""

cleanup = """
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats && test "$(cat /proc/kw_native_maps)" = 0; then
        break
    fi
    sleep 0.1
done
cat /proc/kw_native_stats
cat /proc/kw_native_maps
"""


def check(cpus):
    if cpus:
        idle()
        before = counters(('runtime_opens', 'runtime_closes', 'guest_maps', 'guest_drops',
                           'guest_faults', 'host_backed_mmaps', 'thread_creates', 'reexecs', 'reexec_failures'))
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        root.chmod(0o755)
        for name in ['stay', 'busy'] + [f'old-{i}' for i in range(1, 9)]:
            shutil.copy(out / 'exec-lifetime', root / name)
        for i in range(1, 9):
            (root / f'new-{i}').write_bytes(b'replacement')
        wanted = [b'done'] * 8
        if cpus:
            kernel = 'vmlinux-smp.elf' if cpus == 2 else 'vmlinux.elf'
            cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
                   '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
                   '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
                   '--syscall-mount', f'{root}:/work:x', '--timeout', '60s', '--no-net',
                   '--exec', commands.format(root='/work') + cleanup]
            wanted += [b'tasks 0', b'slots 0', b'buffers 0', b'pending 0', b'runtime_objects 0', b'0']
        else:
            cmd = ['sh', '-c', commands.format(root='.')]
        with (root / 'busy').open('r+b'):
            result = subprocess.run(cmd, cwd=root, capture_output=True, timeout=75)
        (out / f'exec-lifetime-{cpus}.log').write_bytes(result.stdout + result.stderr)
        assert not result.returncode and result.stdout.splitlines() == wanted, (
            result.returncode, result.stdout, result.stderr[-2400:])
        for i in range(1, 9):
            assert (root / f'log-{i}').read_bytes() == b'0123'
            assert (root / f'old-{i}').read_bytes() == b'replacement'
        for image in ('stay', 'busy'):
            with (root / image).open('r+b'):
                pass
    if not cpus:
        print('PASS', os.uname().machine, 'direct Linux concurrent exec')
        return
    idle()
    after = counters(before)
    delta = {key: after[key] - before[key] for key in before}
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 32, delta
    assert delta['guest_maps'] == delta['guest_drops'] == delta['guest_faults'] == 0, delta
    assert delta['host_backed_mmaps'] == 24, delta
    assert delta['reexecs'] == 24 and delta['reexec_failures'] == 32, delta
    assert not delta['thread_creates'], delta
    print('PASS', kernel, 'concurrent exec, rollback and mappings', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', action='store_true')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    check(0)
    if not args.direct:
        for n in ([args.cpus] if args.cpus else (1, 2)):
            check(n)
