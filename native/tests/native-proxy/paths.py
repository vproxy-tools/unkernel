# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Exercise path resolution on Linux and across local, kwfilefs and 9P mounts."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

out = Path(__file__).resolve().parent.parent.parent / 'build/native-proxy'
payload = bytes(range(256)) * 73 + b'\0end'

script = r"""
set -ex
mkdir "$root/local"
cd "$root/local"
printf local >name
/rx/paths guest "$root"
test "$(cat after/file)" = body
test "$(cat in)" = export
test "$(cat "$root/ro/after/file")" = body
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def prepare(root, app, guest):
    (root / 'bin').mkdir()
    shutil.copy(app, root / 'bin/paths')
    (root / 'bin/paths').chmod(0o755)
    rw = root / ('export' if guest else 'rw')
    p9 = root / ('share' if guest else 'p9')
    rw.mkdir()
    p9.mkdir()
    (rw / 'name').write_bytes(b'export')
    (rw / 'source').write_bytes(payload)
    (p9 / 'name').write_bytes(b'9p')
    (root / 'local').mkdir()
    if guest:
        # Same absolute paths as in the guest, outside the exports. A Host
        # retry after ENOENT would find and potentially alter these files.
        (root / 'local/name').write_bytes(b'host')
        (root / 'rw').mkdir()
        (root / 'rw/host-only').write_bytes(b'untouched')
    else:
        (root / 'local/name').write_bytes(b'local')
        (root / 'ro').mkdir()
        (root / 'ro/name').write_bytes(b'export')
    return rw, p9


def verify(rw, p9):
    assert (rw / 'after/file').read_bytes() == b'body'
    assert (rw / 'after/file').stat().st_mode & 0o777 == 0o600
    assert (rw / 'name').read_bytes() == b'export'
    assert (p9 / 'name').read_bytes() == b'9p'
    assert not (rw / 'denied').exists() and not (rw / 'lost').exists()
    assert os.readlink(rw / 'relative') == '../local/name'
    for path in (rw / 'source', rw / 'return', p9 / 'output', rw / 'roundtrip'):
        assert path.read_bytes() == payload, path


def direct(app):
    with tempfile.TemporaryDirectory(dir='/tmp') as folder:
        root = Path(folder)
        rw, p9 = prepare(root, app, False)
        result = subprocess.run([root / 'bin/paths', 'direct', root], cwd=root / 'local',
                                capture_output=True, timeout=15)
        if result.returncode or result.stdout != b'PASS-PATHS\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr))
        verify(rw, p9)
        print('PASS', os.uname().machine, 'direct Linux paths')


def check(cpus):
    from limits import counters, idle
    idle()
    names = ('guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes')
    before = counters(names)
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='uk-paths-') as folder:
        root = Path(folder)
        rw, p9 = prepare(root, out / 'paths', True)
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/bin:/rx:rx',
               '--syscall-mount', f'{rw}:{root}/rw:rw',
               '--syscall-mount', f'{rw}:{root}/ro:r',
               '--mount', f'{p9}:{root}/p9',
               '--timeout', '45s', '--no-net', '--exec', f'root={root}\n' + script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'paths-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-PATHS', b'tasks 0', b'slots 0', b'buffers 0', b'pending 0', b'runtime_objects 0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1600:]))
        verify(rw, p9)
        assert (root / 'local/name').read_bytes() == b'host'
        assert (root / 'rw/host-only').read_bytes() == b'untouched'
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    assert delta['guest_installs'] == delta['guest_closes'] > 0, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] > 0, delta
    print('PASS', kernel, 'local, kwfilefs and 9P paths', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'paths')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'paths')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
