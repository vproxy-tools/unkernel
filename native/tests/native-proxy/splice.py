# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check sendfile and splice across local files, pipes and both TCP backends."""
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
mkdir /tmp/transfer
cd /tmp/transfer
/rx/splice guest
test "$(cat /rw/export)" = untouched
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
        if result.returncode or result.stdout != b'PASS-SPLICE-LOCAL\n':
            raise AssertionError((result.returncode, result.stdout, result.stderr))
        source = (Path(folder) / 'source').read_bytes()
        target = (Path(folder) / 'target').read_bytes()
        assert target[:90] == source[13:42] + source[66:90] + source[-37:]
        assert target[509:568] == source[123:182]
        for start in (4096, 12288):
            assert target[start:start + 4096] == source[start:start + 4096]
    print('PASS', os.uname().machine, 'direct Linux sendfile and splice')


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
        (root / 'rw/export').write_bytes(b'untouched')
        shutil.copy(out / 'splice', root / 'bin')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/bin:/rx:rx',
               '--syscall-mount', f'{root}/rw:/rw:rw', '--syscall-netns=worknet',
               '--timeout', '45s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        (out / f'splice-{cpus}.log').write_bytes(result.stdout + result.stderr)
        if result.returncode or result.stdout.splitlines() != [
                b'PASS-SPLICE-LOCAL', b'PASS-SPLICE-WORKNET', b'tasks 0', b'slots 0',
                b'buffers 0', b'pending 0', b'runtime_objects 0']:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-2000:]))
        assert (root / 'rw/export').read_bytes() == b'untouched'
    idle()
    after = counters(names)
    delta = {key: after[key] - before[key] for key in names}
    assert delta['guest_installs'] == delta['guest_closes'] > 0, delta
    assert delta['runtime_opens'] == delta['runtime_closes'] >= 3, delta
    print('PASS', kernel, 'sendfile and splice', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', nargs='?', type=Path, const=out / 'splice')
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    direct(args.direct or out / 'splice')
    if not args.direct:
        for count in ([args.cpus] if args.cpus else (1, 2)):
            check(count)
