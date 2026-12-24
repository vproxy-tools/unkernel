# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Deliver SIGKILL from each parent mode across a Native to EMU handoff."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from limits import counters, idle, out

script = """
set -ex
UK_GUEST=1 /plain/race /rx/race /plain/race
UK_GUEST=1 /rx/race /rx/race /plain/race
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""


def check(cpus):
    idle()
    before = counters(('guest_signals', 'emu_waits', 'reexec_emu'))
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for name, file in [('rx', 'signal-exec'), ('plain', 'signal-exec-emu')]:
            (root / name).mkdir()
            shutil.copy(out / file, root / name / 'race')
        cmd = [out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
               '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
               '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
               '--syscall-mount', f'{root}/rx:/rx:rx', '--syscall-mount', f'{root}/plain:/plain:r',
               '--timeout', '35s', '--no-net', '--exec', script]
        result = subprocess.run(cmd, capture_output=True, timeout=45)
        (out / f'signal-exec-{cpus}.log').write_bytes(result.stdout + result.stderr)
        stats = b'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n'
        if result.returncode or result.stdout != b'PASS-SIGNAL-EXEC\n' * 2 + stats:
            raise AssertionError((result.returncode, result.stdout, result.stderr[-1400:]))
    idle()
    after = counters(before)
    delta = {k: after[k] - before[k] for k in before}
    assert 1 <= delta['guest_signals'] <= 32, delta
    assert 1 <= delta['reexec_emu'] <= 31 and 1 <= delta['emu_waits'] <= 32, delta
    print('PASS', kernel, '64 child SIGKILL statuses during exec', delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    ref = subprocess.run([out / 'signal-exec'] * 3, capture_output=True, timeout=15)
    assert not ref.returncode and ref.stdout == b'PASS-SIGNAL-EXEC\n', ref
    print('PASS', os.uname().machine, 'direct Linux signals during exec')
    for count in ([args.cpus] if args.cpus else (1, 2)):
        check(count)
