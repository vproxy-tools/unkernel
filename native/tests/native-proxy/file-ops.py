# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise file operations, legacy proc I/O, EFAULT/EOF and I/O accounting."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parent.parent.parent / 'build/native-proxy'
payload = b'abX123GHIJ'
script = r"""
set -ex
cd /tmp/ops
mkdir local
/rx/file-ops guest
/plain/fuse-fault-emu server /tmp/fuse-fault /tmp/fuse-fault.ready /tmp/fuse-fault.counts &
fuse_server=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    if test -f /tmp/fuse-fault.ready; then break; fi
    sleep 0.1
done
test -f /tmp/fuse-fault.ready
/rx/fuse-fault-native client /tmp/fuse-fault
kill -TERM "$fuse_server"
wait "$fuse_server"
test "$(cat /tmp/fuse-fault.counts)" = "0 0"
test "$(cat local/data)" = abX123GHIJ
test "$(cat local/partial)" = X123GHIJ
test "$(cat local/from-rw)" = abX123GHIJ
test ! -e local/bad
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def verify(folder):
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == {
        'data': payload, 'from-local': payload, 'from-rw': payload,
    }


def direct(app):
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        local, rw = root / 'local', root / 'rw'
        local.mkdir()
        rw.mkdir()
        result = subprocess.run([app.resolve(), 'direct'], cwd=root, capture_output=True, timeout=15)
        if result.returncode or result.stdout != b'PASS-FILE-OPS\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr))
        verify(rw)
        assert (local / 'data').read_bytes() == (local / 'from-rw').read_bytes() == payload
        assert (local / 'partial').read_bytes() == b'X123GHIJ'
        assert not (local / 'bad').exists()
        print('PASS', os.uname().machine, 'direct Linux file operations')


def check(cpus):
    from limits import counters, idle
    idle()
    names = ('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'bin').mkdir()
        (root / 'rw').mkdir()
        (root / 'plain').mkdir()
        for name in ('file-ops', 'fuse-fault-native'):
            shutil.copy(out / name, root / 'bin')
        shutil.copy(out / 'fuse-fault-emu', root / 'plain')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/bin:/rx:rx',
               '--syscall-mount', f'{root}/plain:/plain:r',
               '--syscall-mount', f'{root}/rw:/tmp/ops/rw:rw',
               '--timeout', '45s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'file-ops-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-FILE-OPS', b'tasks 0', b'slots 0', b'buffers 0', b'pending 0', b'runtime_objects 0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
        verify(root / 'rw')
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    # close_range may also retire descriptors inherited from the shell.
    assert delta['guest_closes'] >= delta['guest_installs'] > 0, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 3, delta
    print('PASS', kernel, 'Guest file operations', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'file-ops')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'file-ops')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
