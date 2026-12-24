# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Keep an emulated parent's pidfd across both directions of exec."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out

script = """
set -ex
/plain/test /rx/test /plain/test guest
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def check(cpus):
    idle()
    before = counters(('guest_signals', 'reexec_emu', 'reexec_failures'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for name, file in [('rx', 'emu-pidfd-native'), ('plain', 'emu-pidfd')]:
            (root / name).mkdir()
            shutil.copy(out / file, root / name / 'test')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/rx:/rx:rx', '--syscall-mount', f'{root}/plain:/plain:r',
               '--timeout', '35s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=45)
        (out / f'emu-pidfd-{cpus}.log').write_bytes(result.stdout + result.stderr)
        stats = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n'
        if result.returncode or result.stdout != b'PASS-PIDFD\n' + stats:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1400:]))
    idle()
    after = counters(before)
    delta = {k: after[k] - before[k] for k in before}
    assert delta == dict(guest_signals=4, reexec_emu=1, reexec_failures=0), delta
    print('PASS', kernel, 'pidfd across exec, process groups and stale handles', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    ref = subprocess.run([out / 'emu-pidfd-native'] * 3 + ['direct'],
                         capture_output=True, timeout=25)
    assert not ref.returncode and ref.stdout.splitlines() == [b'PASS-PIDFD'], ref
    print('PASS direct Linux pidfd, poll and waitid')
    for cpu in ([args.cpus] if args.cpus else (1, 2)):
        check(cpu)
